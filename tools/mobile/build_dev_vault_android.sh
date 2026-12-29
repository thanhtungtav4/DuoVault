#!/usr/bin/env bash
# Build core/vault-dev and its Kotlin binding into android/generated (not committed).
#   build_dev_vault_android.sh              binding + host library, for JVM tests; no NDK
#   build_dev_vault_android.sh x86_64 ...   also the .so per ABI (x86_64, arm64-v8a)
# Then pass -PduetvaultDevVault=true to Gradle. Debug only: Release never sees it.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$root/android/generated/dev-vault"
cd "$root"
# Homebrew keeps rustup out of PATH.
command -v rustup > /dev/null || PATH="/opt/homebrew/opt/rustup/bin:$PATH"
lib_dir="${CARGO_TARGET_DIR:-$root/target}"
library=libduovault_vault_dev
case "$(uname -s)" in
  Darwin) host_library="$library.dylib"; ndk_host=darwin-x86_64 ;;
  Linux) host_library="$library.so"; ndk_host=linux-x86_64 ;;
  *) echo 'Build on macOS or Linux.' >&2; exit 2 ;;
esac
# Stale output must not stand in for a failed build.
rm -rf "$out"
mkdir -p "$out/java" "$out/host" "$out/jniLibs"
cargo build --locked -p duovault-vault-dev -p uniffi-bindgen
"$lib_dir/debug/uniffi-bindgen" generate --library "$lib_dir/debug/$host_library" \
  --language kotlin --out-dir "$out/java" --no-format
python3 "$root/tools/mobile/redact_dev_vault_kotlin.py" \
  "$out/java/uniffi/duovault_vault_dev/duovault_vault_dev.kt"
cp "$lib_dir/debug/$host_library" "$out/host/"
for abi in "$@"; do
  case "$abi" in
    x86_64) target=x86_64-linux-android ;;
    arm64-v8a) target=aarch64-linux-android ;;
    *) echo "Unsupported ABI: $abi" >&2; exit 2 ;;
  esac
  ndk="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME}}"
  # API 29 is minSdk.
  clang="$ndk/toolchains/llvm/prebuilt/$ndk_host/bin/${target}29-clang"
  [[ -x "$clang" ]] || { echo "NDK clang missing: $clang" >&2; exit 1; }
  rustup target add "$target"
  name="${target//-/_}"
  # Release: unoptimised AES would make a 20 MB photo take many seconds.
  env "CARGO_TARGET_$(tr '[:lower:]' '[:upper:]' <<< "$name")_LINKER=$clang" "CC_$name=$clang" \
    cargo build --locked --release -p duovault-vault-dev --target "$target"
  mkdir -p "$out/jniLibs/$abi"
  cp "$lib_dir/$target/release/$library.so" "$out/jniLibs/$abi/"
done
printf 'Dev vault ready in %s\n' "$out"
