#!/usr/bin/env bash
# Host-only synthetic image through real candidate crypto and Work6 TCP fixture.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ "$(uname -s)" == Darwin ]] || { echo 'macOS Swift host required; unrun' >&2; exit 1; }
work="$(mktemp -d /tmp/duetvault-peer-upload.XXXXXX)"
trap 'rm -rf -- "$work"' EXIT
cd "$root"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$work/target}"
# Never put the opt-in fixture FFI dylib in any caller/shared target. The
# workspace DB test cache remains separately configurable; EXIT removes every
# fixture-bearing compiler artifact regardless of failure or timeout.
core_target="$work/core-target"
mkdir -p "$core_target"
core_target="$(cd -- "$core_target" && pwd -P)"
CARGO_TARGET_DIR="$core_target" cargo build --locked --offline -p duovault-vault-dev --features peer-upload-fixture -p uniffi-bindgen
lib="$core_target/debug/libduovault_vault_dev.dylib"
"$core_target/debug/uniffi-bindgen" generate --library "$lib" --language swift --out-dir "$work" --no-format
xcrun swiftc -swift-version 6 -D DEBUG -D DEV_PEER_HOST_TEST -I "$work" \
  -Xcc "-fmodule-map-file=$work/duovault_vault_devFFI.modulemap" \
  -L "$core_target/debug" -lduovault_vault_dev \
  "$work/duovault_vault_dev.swift" tools/mobile/peer_upload_host.swift -o "$work/dev-peer-upload-host"
install_name="$(otool -D "$lib" | tail -1)"
[[ "$install_name" == "$core_target/debug/"*libduovault_vault_dev.dylib ]]
cmp "$lib" "$install_name"
otool -L "$work/dev-peer-upload-host" | grep -F "$install_name" >/dev/null
case "${1:-}" in
  "") mode=--peer-upload-host-tests ;;
  --exchange) mode=--peer-exchange-host-tests ;;
  *) echo "Unknown host test mode" >&2; exit 2 ;;
esac
DUETVAULT_PEER_UPLOAD_HOST_BIN="$work/dev-peer-upload-host" python3 -Bu tools/db/test_pg17.py "$mode"
