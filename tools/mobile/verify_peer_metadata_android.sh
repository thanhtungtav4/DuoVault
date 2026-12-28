#!/usr/bin/env bash
# Requires explicitly provisioned disposable API29 x86_64 emulator. Never
# starts one, accepts SDK licenses, installs runtimes or touches a physical device.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${ANDROID_HOME:?SDK path required}" "${ANDROID_SERIAL:?owned emulator serial required}" "${DUETVAULT_PEER_AVD_NAME:?owned duetvault_ AVD name required}"
adb="$ANDROID_HOME/platform-tools/adb"
[[ -x "$adb" ]]
python=$(command -v python3)
PYTHONPATH="$root/tools/mobile" "$python" -B -c 'import sys; from peer_metadata_android_launcher import verify_emulator; verify_emulator(*sys.argv[1:])' "$adb" "$ANDROID_SERIAL" "$DUETVAULT_PEER_AVD_NAME"
# Only after verifying ownership and platform, install into that isolated emulator.
cd "$root/android"
./gradlew --offline --no-daemon -PduetvaultMobilePeerEvidence=true assembleDebug assembleDebugAndroidTest
# Recheck in case the emulator was replaced while compiling.
PYTHONPATH="$root/tools/mobile" "$python" -B -c 'import sys; from peer_metadata_android_launcher import verify_emulator; verify_emulator(*sys.argv[1:])' "$adb" "$ANDROID_SERIAL" "$DUETVAULT_PEER_AVD_NAME"
"$adb" -s "$ANDROID_SERIAL" install -r app/build/outputs/apk/debug/app-debug.apk
PYTHONPATH="$root/tools/mobile" "$python" -B -c 'import sys; from peer_metadata_android_launcher import verify_emulator; verify_emulator(*sys.argv[1:])' "$adb" "$ANDROID_SERIAL" "$DUETVAULT_PEER_AVD_NAME"
"$adb" -s "$ANDROID_SERIAL" install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
work=$(mktemp -d /tmp/duetvault-peer-android.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
# Same test-only metadata fixture contract invokes a native client executable.
# Only adb path, serial and explicitly owned AVD name enter launcher argv;
# one-use synthetic peer capabilities are passed later through private stdin.
{
  printf '#!/bin/bash\nexec %q %q %q %q %q\n' "$python" "$root/tools/mobile/peer_metadata_android_launcher.py" "$adb" "$ANDROID_SERIAL" "$DUETVAULT_PEER_AVD_NAME"
} > "$work/dev-peer-metadata-host"
chmod 700 "$work/dev-peer-metadata-host"
cd "$root"
DUETVAULT_PEER_HOST_BIN="$work/dev-peer-metadata-host" "$python" -Bu tools/db/test_pg17.py --peer-host-tests
