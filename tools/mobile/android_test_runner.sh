#!/usr/bin/env bash
# Cargo runner: push one Rust test binary to the emulator and run it there.
# adb shell returns the binary's exit code on every API level we support.
set -euo pipefail
binary="$1"
shift
remote="/data/local/tmp/$(basename -- "$binary")"
"$DUETVAULT_ADB" push "$binary" "$remote" >/dev/null
"$DUETVAULT_ADB" shell chmod 755 "$remote"
rc=0
"$DUETVAULT_ADB" shell "$remote" "$@" || rc=$?
"$DUETVAULT_ADB" shell rm -f "$remote"
exit "$rc"
