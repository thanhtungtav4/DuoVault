#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
[[ $(uname -s) == Darwin ]]
xcodebuild -version
xcrun swiftc --version
arch=$(uname -m)
case "$arch" in arm64) sim=aarch64-apple-ios-sim;; x86_64) sim=x86_64-apple-ios;; *) exit 1;; esac
device=aarch64-apple-ios
rustup target add "$device" "$sim" --toolchain 1.90.0
for target in "$device" "$sim"; do
  tree "$target"
  timed "$target-clean" cargo build --locked -p duovault-core --target "$target"
  timed "$target-repeat" cargo build --locked -p duovault-core --target "$target"
  lib="$CARGO_TARGET_DIR/$target/debug/libduovault_core.a"
  test -s "$lib"
  file "$lib"
  xcrun lipo -info "$lib"
  stat -f '%z bytes %N' "$lib"
  nm -g "$lib" > "$out/symbols-$target.txt"
  grep -m 5 'duovault_core.*core_version' "$out/symbols-$target.txt"
done
mkdir -p "$out/native/Probe" "$out/native/ProbeTests" "$out/headers"
"$bindgen" generate --library "$CARGO_TARGET_DIR/debug/libduovault_core.dylib" --language swift --out-dir "$out/generated" --no-format
cp "$out/generated/duovault_coreFFI.h" "$out/headers/"
cp "$out/generated/duovault_coreFFI.modulemap" "$out/headers/module.modulemap"
cp "$out/generated/duovault_core.swift" "$out/native/Probe/"
xcodebuild -create-xcframework \
  -library "$CARGO_TARGET_DIR/$device/debug/libduovault_core.a" -headers "$out/headers" \
  -library "$CARGO_TARGET_DIR/$sim/debug/libduovault_core.a" -headers "$out/headers" \
  -output "$out/native/DuoVaultCore.xcframework"
plutil -p "$out/native/DuoVaultCore.xcframework/Info.plist"
du -sk "$out/native/DuoVaultCore.xcframework"
cp "$root/spikes/s8/ios-project.yml" "$out/native/project.yml"
cp "$root/spikes/s8/ProbeApp.swift" "$out/native/Probe/"
sed "s/@EXPECTED@/$expected/g" "$root/spikes/s8/ProbeTests.swift" > "$out/native/ProbeTests/ProbeTests.swift"
cd "$out/native"
xcodegen generate
udid=$(xcrun simctl list devices available --json | python3 -c 'import json,sys,re; d=json.load(sys.stdin)["devices"]; x=next(x for k,v in d.items() if "iOS-" in k for x in v if x["name"].startswith("iPhone")); assert re.fullmatch(r"[a-fA-F0-9-]{36}",x["udid"]); print(x["udid"]); print(x["name"],file=sys.stderr)')
printf 'Simulator %s\n' "$udid"
xcrun simctl list runtimes
timed ios-device-app xcodebuild build -project S8Probe.xcodeproj -scheme S8Probe -destination 'generic/platform=iOS' -derivedDataPath "$out/device-build" CODE_SIGNING_ALLOWED=NO
timed ios-simulator-runtime xcodebuild test -project S8Probe.xcodeproj -scheme S8Probe -destination "platform=iOS Simulator,id=$udid" -parallel-testing-enabled NO -derivedDataPath "$out/sim-build" -resultBundlePath "$out/test.xcresult" CODE_SIGNING_ALLOWED=NO
xcrun xcresulttool get test-results summary --path "$out/test.xcresult" | tee "$out/summary.json"
python3 "$root/tools/mobile/check_runtime_results.py" ios "$out/summary.json" --minimum 2
app="$out/sim-build/Build/Products/Debug-iphonesimulator/S8Probe.app/S8Probe"
test -s "$app"
stat -f '%z bytes %N' "$app"
# Xcode 16 Debug may link app code into a debug dylib, with the small executable
# acting as a launch stub. Measure and inspect the actual linked Mach-O, not the stub.
linked="$app"
if [[ -f "$app.debug.dylib" ]]; then
  linked="$app.debug.dylib"
  stat -f '%z bytes %N' "$linked"
fi
file "$linked"
xcrun otool -L "$app"
xcrun nm "$linked" > "$out/app-symbols.txt"
grep -m 5 'duovault_core.*core_version' "$out/app-symbols.txt"
# Debug capability only: do not claim a live breakpoint from a symbol lookup.
xcrun lldb --batch -o "target create \"$linked\"" -o 'image lookup -rn duovault_core.*core_version' > "$out/debug-lookup.txt" 2>&1 || true
cat "$out/debug-lookup.txt"
printf 'S8 iOS packaged native linkage and simulator test PASS; physical device not run.\n'
