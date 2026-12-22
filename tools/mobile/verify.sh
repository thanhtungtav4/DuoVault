#!/usr/bin/env bash
# Local smoke for the demo app; no signing, credentials, backend or real data.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
case "${1:-}" in
  android)
    shift
    cd android
    exec ./gradlew --no-daemon --console=plain assembleDebug testDebugUnitTest lintDebug "$@"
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
    cd ios
    xcodegen generate
    exec xcodebuild test -project DuoVault.xcodeproj -scheme DuoVault \
      -destination "platform=iOS Simulator,id=$udid" -parallel-testing-enabled NO \
      -derivedDataPath "$out/DerivedData" -resultBundlePath "$out/test.xcresult" \
      CODE_SIGNING_ALLOWED=NO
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
