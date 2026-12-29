#!/usr/bin/env bash
# Run core/vault-crypto tests, the core/vault-store unit tests and its tests on a
# real file system, including the shared vectors, on a mobile runtime.
#   verify_core_crypto.sh aarch64-apple-ios-sim SIMULATOR_UDID
#   verify_core_crypto.sh x86_64-linux-android      (called by verify_android_runtime.sh)
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
target="${1:?target}"
case "$target" in
  aarch64-apple-ios-sim)
    udid="${2:?simulator UDID}"
    [[ "$udid" =~ ^[A-Fa-f0-9-]{36}$ ]] || { echo 'Invalid simulator UDID' >&2; exit 2; }
    export CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUNNER="xcrun simctl spawn $udid"
    ;;
  x86_64-linux-android)
    : "${DUETVAULT_ADB:?}" "${ANDROID_SERIAL:?}"
    ndk="${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_HOME:?}}"
    clang="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android29-clang"
    [[ -x "$clang" ]] || { echo "NDK clang missing: $clang" >&2; exit 1; }
    export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$clang"
    export CC_x86_64_linux_android="$clang"
    export CARGO_TARGET_X86_64_LINUX_ANDROID_RUNNER="bash $root/tools/mobile/android_test_runner.sh"
    ;;
  *)
    echo "Unsupported target: $target" >&2
    exit 2
    ;;
esac
cd "$root"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
rustup target add "$target"
cargo test --locked --target "$target" -p duovault-vault-crypto --lib --tests 2>&1 | tee "$log"
cargo test --locked --target "$target" -p duovault-vault-store --lib --test std_disk 2>&1 | tee -a "$log"
# A green exit without these lines means the vectors never ran on the device.
for name in files_match sealed_boxes_match key_tree_opens_the_boxes password_slot_opens \
  devices_and_grant_match manifests_match pairing_and_transfer_match backup_opens \
  key_rings_match; do
  tr -d '\r' < "$log" | grep -qx "test vectors::$name ... ok" || {
    echo "Vector test did not pass on $target: $name" >&2
    exit 1
  }
done
# Published Noise and exact-suite Python protocol comparisons must also run.
for name in noise_matches_published_cacophony_vector noise_rejects_modified_vector \
  hpke_matches_independent_python_and_rejects_changes \
  stream_be32_matches_independent_python_and_rejects_changes; do
  tr -d '\r' < "$log" | grep -qx "test protocol_vectors::$name ... ok" || {
    echo "Protocol vector test did not pass on $target: $name" >&2
    exit 1
  }
done
# The host cannot stand in for this: std's file lock is missing on Android only.
for name in a_real_folder_behaves_like_the_model a_leftover_writer_keeps_the_folder_locked \
  killing_the_process_never_loses_a_reported_import; do
  tr -d '\r' < "$log" | grep -qx "test $name ... ok" || {
    echo "File system test did not pass on $target: $name" >&2
    exit 1
  }
done
printf 'Shared crypto vectors and file system tests passed on %s\n' "$target"
