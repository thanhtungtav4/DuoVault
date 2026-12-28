#!/usr/bin/env bash
# Build core/vault-dev and its Swift binding into ios/Generated (not committed).
# XcodeGen runs this first. Simulator + Debug only: Release never links it.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
out="$root/ios/Generated"
target=aarch64-apple-ios-sim
cd "$root"
# Homebrew keeps rustup out of PATH.
command -v rustup > /dev/null || PATH="/opt/homebrew/opt/rustup/bin:$PATH"
lib_dir="${CARGO_TARGET_DIR:-$root/target}"
rustup target add "$target"
# Release: unoptimised AES would make a 20 MB photo take many seconds.
IPHONEOS_DEPLOYMENT_TARGET=16.0 cargo build --locked --release -p duovault-vault-dev --target "$target"
cargo build --locked -p duovault-vault-dev -p uniffi-bindgen
mkdir -p "$out"
"$lib_dir/debug/uniffi-bindgen" generate --library "$lib_dir/debug/libduovault_vault_dev.dylib" \
  --language swift --out-dir "$out" --no-format
mv "$out/duovault_vault_devFFI.modulemap" "$out/module.modulemap"
cp "$lib_dir/$target/release/libduovault_vault_dev.a" "$out/"
printf 'Dev vault ready in %s\n' "$out"
