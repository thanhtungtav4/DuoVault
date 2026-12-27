#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]]
java -version
ndk="${ANDROID_HOME:?}/ndk/27.3.13750724"
[[ -d "$ndk" ]] && grep -Eq '^Pkg.Revision[[:space:]]*=[[:space:]]*27\.3\.13750724$' "$ndk/source.properties"
export ANDROID_NDK_HOME="$ndk"
export ANDROID_NDK_ROOT="$ndk"
rustup target add aarch64-linux-android x86_64-linux-android --toolchain 1.90.0
tree aarch64-linux-android
tree x86_64-linux-android
timed cargo-ndk-install cargo install cargo-ndk --version 4.1.2 --locked --root "$out/ndk-tool"
export PATH="$out/ndk-tool/bin:$PATH"
cargo ndk --version
mkdir -p "$out/native"
# cargo-ndk 4.1.2 uses --platform/-P; lower-case -p selects the Cargo package.
# Limit the environment inherited by the third-party tool: its panic hook dumps env.
ndk_build=(env -i "HOME=$HOME" "PATH=$PATH" "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" "RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}"
  RUSTUP_TOOLCHAIN=1.90.0 "CARGO_TARGET_DIR=$CARGO_TARGET_DIR" "ANDROID_HOME=$ANDROID_HOME"
  "ANDROID_NDK_HOME=$ANDROID_NDK_HOME" LANG=C.UTF-8 cargo ndk
  --target arm64-v8a --target x86_64 --platform 29 --output-dir "$out/native" build --locked --package duovault-core)
timed android-clean "${ndk_build[@]}"
timed android-repeat "${ndk_build[@]}"
for abi in arm64-v8a x86_64; do
  lib="$out/native/$abi/libduovault_core.so"
  test -s "$lib"
  file "$lib"
  stat -c '%s bytes %n' "$lib"
  "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf" --wide --file-header --sections --symbols "$lib" > "$out/elf-$abi.txt"
  grep -m 5 'duovault_core.*core_version' "$out/elf-$abi.txt"
  grep -m 3 '\.debug_' "$out/elf-$abi.txt" || true
done
# Kotlin bindings generated using official Android mode, no hand modifications.
printf '[bindings.kotlin]\nandroid = true\n' > "$out/uniffi.toml"
"$bindgen" generate --library "$CARGO_TARGET_DIR/debug/libduovault_core.so" --language kotlin --config "$out/uniffi.toml" --out-dir "$out/kotlin" --no-format
# Only this isolated hosted spike checkout is mutated to wire the experiment.
mkdir -p android/s8bridge/src/main/java android/s8bridge/src/main/jniLibs
cp -R "$out/kotlin/uniffi" android/s8bridge/src/main/java/
cp -R "$out/native/arm64-v8a" "$out/native/x86_64" android/s8bridge/src/main/jniLibs/
cp spikes/s8/android-library.gradle.kts android/s8bridge/build.gradle.kts
printf '<manifest xmlns:android="http://schemas.android.com/apk/res/android" />\n' > android/s8bridge/src/main/AndroidManifest.xml
printf 'android-library = { id = "com.android.library", version.ref = "agp" }\n' >> android/gradle/libs.versions.toml
python3 - <<'PY'
from pathlib import Path
p=Path("android/build.gradle.kts")
s=p.read_text()
assert s.count("plugins {") == 1
p.write_text(s.replace("plugins {","plugins {\n    alias(libs.plugins.android.library) apply false",1))
p=Path("android/settings.gradle.kts")
with p.open("a") as f: f.write('\ninclude(":s8bridge")\n')
PY
cd android
timed android-aar ./gradlew --no-daemon --console=plain :s8bridge:assembleDebug
aar="$root/android/s8bridge/build/outputs/aar/s8bridge-debug.aar"
test -s "$aar"
stat -c '%s bytes %n' "$aar"
# Verify both exact native binaries in the AAR, plus classes.jar.
python3 - "$aar" "$out/native" <<'PY'
import hashlib,sys,zipfile
from pathlib import Path
with zipfile.ZipFile(sys.argv[1]) as z:
    assert z.getinfo("classes.jar").file_size > 0
    for abi in ("arm64-v8a","x86_64"):
        name=f"jni/{abi}/libduovault_core.so"
        actual=z.read(name)
        expected=(Path(sys.argv[2])/abi/"libduovault_core.so").read_bytes()
        assert actual==expected and len(actual)>0
        print(name,len(actual),hashlib.sha256(actual).hexdigest())
PY
# App consumes the packaged AAR file rather than the library project/source.
printf '\ndependencies {\n    debugImplementation(files("../s8bridge/build/outputs/aar/s8bridge-debug.aar"))\n    debugImplementation("net.java.dev.jna:jna:5.19.1@aar")\n}\n' >> app/build.gradle.kts
mkdir -p app/src/androidTestDebug/java/com/duovault/app
sed "s/@EXPECTED@/$expected/g" "$root/spikes/s8/NativeCorePackageTest.kt" > app/src/androidTestDebug/java/com/duovault/app/NativeCorePackageTest.kt
timed android-native-app ./gradlew --no-daemon --console=plain :app:assembleDebug :app:assembleDebugAndroidTest
apk="$root/android/app/build/outputs/apk/debug/app-debug.apk"
test -s "$apk"
stat -c '%s bytes %n' "$apk"
python3 - "$apk" <<'PY'
import sys,zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for abi in ("arm64-v8a","x86_64"):
        for lib in ("libduovault_core.so","libjnidispatch.so"):
            name=f"lib/{abi}/{lib}"
            assert z.getinfo(name).file_size > 0
            print(name,z.getinfo(name).file_size)
PY
cd "$root"
# Same ownership, KVM, API29 and fail-closed result guards as the actual runtime workflow.
bash tools/mobile/verify_android_runtime.sh
python3 - <<'PY'
from pathlib import Path
import xml.etree.ElementTree as ET
root=Path("android/app/build/outputs/androidTest-results/connected/debug")
found=[]
for path in root.rglob("*.xml"):
    for case in ET.parse(path).getroot().iter("testcase"):
        if case.attrib.get("classname") == "com.duovault.app.NativeCorePackageTest":
            assert not any(case.find(tag) is not None for tag in ("failure","error","skipped"))
            found.append(case.attrib["name"])
assert sorted(found)==["nativeInvalidInput","nativeVersionAndLock"],found
print("S8 Android packaged AAR native tests 2/2 on API29: PASS; arm64 package only, physical device not run.")
PY
