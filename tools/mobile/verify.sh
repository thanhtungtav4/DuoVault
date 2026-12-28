#!/usr/bin/env bash
# Local smoke for the demo app; no signing, credentials, backend or real data.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
case "${1:-}" in
  android)
    shift
    python3 -m unittest discover -s tools/mobile -p 'test_*.py'
    cd android
    ./gradlew --no-daemon --console=plain assembleDebug testDebugUnitTest lintDebug assembleRelease lintRelease "$@"
    python3 "$root/tools/mobile/check_release_artifact.py" android \
      app/build/outputs/apk/release/app-release-unsigned.apk
    # Release must remain clean even when the opt-in Debug feature is enabled.
    # This release-only build does not require the generated Debug bindings or NDK.
    ./gradlew --no-daemon --console=plain assembleRelease lintRelease "$@" -PduetvaultDevVault=true
    exec python3 "$root/tools/mobile/check_release_artifact.py" android \
      app/build/outputs/apk/release/app-release-unsigned.apk
    ;;
  ios)
    if (( $# != 3 )); then
      printf 'Usage: %s ios SIMULATOR_UDID ABSOLUTE_RESULT_DIR\n' "$0" >&2
      exit 2
    fi
    udid="$2"
    out="$3"
    if [[ ! "$udid" =~ ^[A-Fa-f0-9]{8}(-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}$ || "$out" != /* ]]; then
      printf 'Expected an iOS simulator UUID and an absolute result directory.\n' >&2
      exit 2
    fi
    if [[ -e "$out/test.xcresult" ]]; then
      printf 'Choose a new result directory; will not overwrite XCTest evidence.\n' >&2
      exit 2
    fi
    mkdir -p -- "$out"
    python3 -m unittest discover -s tools/mobile -p "test_*.py"
    cd ios
    xcodegen generate
    xcodebuild test -project DuoVault.xcodeproj -scheme DuoVault \
      -destination "platform=iOS Simulator,id=$udid" -parallel-testing-enabled NO \
      -derivedDataPath "$out/DerivedData" -resultBundlePath "$out/test.xcresult" \
      CODE_SIGNING_ALLOWED=NO
    xcodebuild build -project DuoVault.xcodeproj -scheme DuoVault -configuration Release \
      -destination "platform=iOS Simulator,id=$udid" \
      -derivedDataPath "$out/DerivedData" CODE_SIGNING_ALLOWED=NO
    exec python3 "$root/tools/mobile/check_release_artifact.py" ios \
      "$out/DerivedData/Build/Products/Release-iphonesimulator/DuoVault.app"
    ;;
  schema)
    python3 backend/db/check_static.py
    python3 backend/db/test_migration_runner.py
    ;;
  *)
    printf 'Usage: %s android [Gradle flags] | ios SIMULATOR_UDID ABSOLUTE_RESULT_DIR | schema\n' "$0" >&2
    exit 2
    ;;
esac
