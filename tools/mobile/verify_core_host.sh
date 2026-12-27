#!/usr/bin/env bash
# Host-only UniFFI feasibility probe; not XCFramework/AAR or S8 sign-off.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ $# != 1 || $1 != /* || $(uname -s) != Darwin ]]; then
  printf 'Usage (macOS, existing cached Rust + Xcode): %s ABSOLUTE_NEW_RESULT_DIR\n' "$0" >&2
  exit 2
fi
out="$1"
if [[ -e "$out" ]]; then
  printf 'Choose an unused result directory; refusing to overwrite evidence.\n' >&2
  exit 2
fi
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$out/target}"
if [[ $CARGO_TARGET_DIR != /* ]]; then
  printf 'CARGO_TARGET_DIR must be absolute.\n' >&2
  exit 2
fi
mkdir -p "$out/swift" "$out/kotlin"
cd "$root"
rustc --version
cargo --version
xcrun swiftc --version
# The expected version comes from Cargo metadata, not from the FFI response.
expected="$(cargo metadata --locked --offline --no-deps --format-version 1 | python3 -c 'import json,sys; p=[p for p in json.load(sys.stdin)["packages"] if p["name"]=="duovault-core"]; assert len(p)==1; print(p[0]["version"])')"
# This records the actual dependency graph, not just exported symbol names.
cargo tree --locked --offline -p duovault-core --edges normal > "$out/dependency-tree.txt"
if grep -q 'duovault-server-digest' "$out/dependency-tree.txt"; then
  printf 'Server-only digest crate appears in mobile core dependency tree.\n' >&2
  exit 1
fi
/usr/bin/time -p cargo build --locked --offline -p duovault-core -p uniffi-bindgen > "$out/build.log" 2>&1
cargo test --locked --offline -p duovault-core > "$out/tests.log" 2>&1
lib="$CARGO_TARGET_DIR/debug/libduovault_core.dylib"
bindgen="$CARGO_TARGET_DIR/debug/uniffi-bindgen"
file "$lib"
"$bindgen" generate --library "$lib" --language swift --out-dir "$out/swift" --no-format
"$bindgen" generate --library "$lib" --language kotlin --out-dir "$out/kotlin" --no-format
# The generated module map uses the original header beside it; no patching the binding.
cat > "$out/swift/HostProbe.swift" <<'SWIFT'
import Foundation
@main struct HostProbe {
    static func main() throws {
        precondition(CommandLine.arguments.count == 2)
        precondition(coreVersion() == CommandLine.arguments[1])
        precondition(formatVersion() == 0)
        let session = CoreSession()
        precondition(session.lockState() == .locked)
        try session.lock()
        try session.lock()
        do { try session.requireUnlocked(); fatalError("unexpected unlocked") }
        catch CoreError.VaultLocked {}
        do { try ensureFormatVersionSupported(version: 0); fatalError("unexpected format support") }
        catch CoreError.UnsupportedFormatVersion {}
        print("Swift host real UniFFI: version matches, format 0, locked, lock idempotent, denied unlock and format: PASS")
    }
}
SWIFT
/usr/bin/time -p xcrun swiftc -swift-version 6 -I "$out/swift" \
  -Xcc "-fmodule-map-file=$out/swift/duovault_coreFFI.modulemap" \
  -L "$CARGO_TARGET_DIR/debug" -lduovault_core \
  "$out/swift/duovault_core.swift" "$out/swift/HostProbe.swift" \
  -o "$out/swift/host-probe" > "$out/swift-build.log" 2>&1
"$out/swift/host-probe" "$expected" | tee "$out/swift-result.txt"
otool -L "$out/swift/host-probe" > "$out/swift-linked-libraries.txt"
# Verify that the host executable really links the build output; don't rely on a mock.
grep -F "$CARGO_TARGET_DIR/debug/" "$out/swift-linked-libraries.txt" | grep -q 'libduovault_core.dylib'
stat -f '%z bytes %N' "$lib" "$out/swift/host-probe" | tee "$out/size.txt"
printf 'Kotlin generated only (no JVM/Android compile or link in this runner).\n'
printf 'Host preflight PASS. Not an iOS/Android package, runtime test, crypto decision, or gate claim.\n'
