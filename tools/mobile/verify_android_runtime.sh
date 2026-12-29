#!/usr/bin/env bash
# Disposable hosted Linux emulator evidence. No real accounts or backend.
# No argument: Android connected tests. --dev-otp-evidence: the same plus the
# native OTP case. --dev-vault: the same plus the encrypted test vault, built from
# core/vault-dev. --core-crypto: the Rust test binaries of core/vault-crypto,
# including the shared vectors, run on the emulator instead.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ $(uname -s) != Linux || ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted || -z ${RUNNER_TEMP:-} || -z ${ANDROID_HOME:-} || -z ${GITHUB_RUN_ID:-} || -z ${GITHUB_RUN_ATTEMPT:-} ]]; then
  echo 'Run only in the isolated Linux Actions job with Android SDK and RUNNER_TEMP.' >&2
  exit 2
fi
# Normal runtime always runs unchanged; only the fixed owned wrapper may request
# extra native OTP evidence. The inherited flock must be valid in this process.
native_otp=0
core_crypto=0
dev_vault=0
if [[ $# == 1 && "$1" == --dev-otp-evidence ]]; then
  python3 -Bu "$root/infra/scripts/g0_stack_lock.py" --verify-inherited
  native_otp=1
elif [[ $# == 1 && "$1" == --core-crypto ]]; then
  core_crypto=1
elif [[ $# == 1 && "$1" == --dev-vault ]]; then
  dev_vault=1
elif [[ $# != 0 ]]; then
  echo 'Unexpected runtime mode' >&2; exit 2
fi
if [[ ! "$GITHUB_RUN_ID" =~ ^[0-9]+$ || ! "$GITHUB_RUN_ATTEMPT" =~ ^[0-9]+$ ]]; then
  echo 'Invalid run identifier.' >&2
  exit 2
fi
# Before the emulator starts: a build failure should not cost its boot time.
if [[ "$dev_vault" == 1 ]]; then bash "$root/tools/mobile/build_dev_vault_android.sh" x86_64; fi
work="$RUNNER_TEMP/duetvault-api29-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
mkdir "$work"
export ANDROID_AVD_HOME="$work/avd"
mkdir "$ANDROID_AVD_HOME"
serial=emulator-5554
avd_name="duetvault_api29_${GITHUB_RUN_ID}_${GITHUB_RUN_ATTEMPT}"
image='system-images;android-29;google_apis;x86_64'
adb="$ANDROID_HOME/platform-tools/adb"
emulator="$ANDROID_HOME/emulator/emulator"
# Hosted images need not export command-line tools on PATH.
# Prefer the SDK's own canonical tools; no downloads or license acceptance to discover them.
cli=""
for candidate in "$ANDROID_HOME/cmdline-tools/latest/bin" "$ANDROID_HOME/cmdline-tools/20.0/bin"; do
  if [[ -x "$candidate/sdkmanager" && -x "$candidate/avdmanager" ]]; then cli="$candidate"; break; fi
done
[[ -n "$cli" ]] || { echo 'SDK cmdline-tools sdkmanager/avdmanager missing' >&2; exit 1; }
export PATH="$cli:$PATH"
printf 'SDK command-line tools: %s\n' "$cli"
[[ -x "$adb" ]] || { echo 'SDK platform-tools adb missing' >&2; exit 1; }
# Fail closed on adb failure, not just a nonempty listing.
if ! listing=$("$adb" devices); then echo 'Cannot enumerate Android devices' >&2; exit 1; fi
devices=$(printf '%s\n' "$listing" | awk 'NR > 1 && NF { print $1 }')
if [[ -n "$devices" ]]; then
  echo 'Preexisting Android device detected; refusing to run.' >&2
  exit 1
fi
# Standard GitHub Linux host only: fail rather than use slow software CPU emulation.
[[ -c /dev/kvm ]] || { echo 'KVM device unavailable' >&2; exit 1; }
if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
  command -v setfacl >/dev/null
  # Only this job's UID, not world-writable access, on the disposable hosted VM.
  sudo setfacl -m "u:$(id -u):rw" /dev/kvm
fi
[[ -r /dev/kvm && -w /dev/kvm ]]
if [[ ! -x "$emulator" ]]; then
  # Never auto-accept legal terms. Existing SDK license acceptance is required.
  sdkmanager --install emulator </dev/null
fi
"$emulator" -version
"$emulator" -accel-check
sdkmanager --install "$image" </dev/null
printf 'no\n' | avdmanager create avd --name "$avd_name" --package "$image"
"$emulator" -avd "$avd_name" -port 5554 -accel on -gpu swiftshader_indirect \
  -no-window -no-audio -no-snapshot -wipe-data -no-boot-anim > "$work/emulator.log" 2>&1 &
pid=$!
cleanup() {
  # Serial alone is not ownership. Ask for the unique AVD name before sending emu kill.
  local actual
  if actual=$(timeout 5 "$adb" -s "$serial" emu avd name 2>/dev/null | awk 'NR == 1 { print }' | tr -d '\r') && [[ "$actual" == "$avd_name" ]]; then
    timeout 5 "$adb" -s "$serial" emu kill >/dev/null 2>&1 || true
  fi
  if kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null || true; fi
  wait "$pid" 2>/dev/null || true
}
trap cleanup EXIT
if ! timeout 180 "$adb" -s "$serial" wait-for-device; then
  tail -n 40 "$work/emulator.log" >&2
  exit 1
fi
ready=0
deadline=$((SECONDS + 180))
while (( SECONDS < deadline )); do
  if [[ $(timeout 5 "$adb" -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r') == 1 ]]; then
    ready=1
    break
  fi
  sleep 2
done
if [[ "$ready" != 1 ]]; then tail -n 40 "$work/emulator.log" >&2; exit 1; fi
listing=$("$adb" devices)
[[ $(printf '%s\n' "$listing" | awk 'NR > 1 && NF { print $1, $2 }') == "$serial device" ]]
actual_name=$(timeout 5 "$adb" -s "$serial" emu avd name | awk 'NR == 1 { print }' | tr -d '\r')
[[ "$actual_name" == "$avd_name" ]]
api=$("$adb" -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r')
abi=$("$adb" -s "$serial" shell getprop ro.product.cpu.abi | tr -d '\r')
hardware=$("$adb" -s "$serial" shell getprop ro.hardware | tr -d '\r')
printf 'Runtime device: %s API %s ABI %s hardware %s\n' "$serial" "$api" "$abi" "$hardware"
[[ "$api" == 29 && "$abi" == x86_64 && ( "$hardware" == ranchu || "$hardware" == goldfish ) ]]
"$adb" -s "$serial" shell input keyevent 82
"$adb" -s "$serial" shell settings put global window_animation_scale 0
"$adb" -s "$serial" shell settings put global transition_animation_scale 0
"$adb" -s "$serial" shell settings put global animator_duration_scale 0
export ANDROID_SERIAL="$serial"
if [[ "$core_crypto" == 1 ]]; then
  export DUETVAULT_ADB="$adb"
  bash "$root/tools/mobile/verify_core_crypto.sh" x86_64-linux-android
  exit 0
fi
results="$root/android/app/build/outputs/androidTest-results/connected/debug"
[[ ! -e "$results" ]] || { echo 'Stale connected results directory; refuse to reuse evidence.' >&2; exit 1; }
cd "$root/android"
gradle_args=(--no-daemon --console=plain)
result_args=()
if [[ "$native_otp" == 1 ]]; then
  gradle_args+=(-PduetvaultMobileOtpEvidence=true)
  result_args+=(--native-otp)
fi
if [[ "$dev_vault" == 1 ]]; then
  gradle_args+=(-PduetvaultDevVault=true)
  result_args+=(--dev-vault)
  # The same core through JNA on this host, plus lint of the opt-in sources.
  # Release is built with the same switch on: it must still carry none of the vault.
  ./gradlew "${gradle_args[@]}" testDebugUnitTest lintDebug assembleRelease
  python3 "$root/tools/mobile/check_release_artifact.py" android \
    app/build/outputs/apk/release/app-release-unsigned.apk
fi
rc=0
./gradlew "${gradle_args[@]}" connectedDebugAndroidTest || rc=$?
# Only synthetic capture status messages, no screenshots or app/user data.
timeout 10 "$adb" -s "$serial" logcat -d -s 'DuoVaultSecureTest:I' '*:S' | \
  grep -E 'DuoVaultSecureTest.*(space-detail|quota): (capture unavailable|app content redacted)$' || true
# A failing Gradle run remains a failure, even when diagnostic logging succeeds.
if (( rc != 0 )); then exit "$rc"; fi
cd "$root"
python3 tools/mobile/check_runtime_results.py android "$results" "${result_args[@]}"
