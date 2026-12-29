#!/usr/bin/env bash
# Host-only regression of the exact Foundation reader used by the iOS picker.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ "$(uname -s)" == Darwin ]] || { echo "Mac host unavailable; unrun" >&2; exit 1; }
work="$(mktemp -d /tmp/duetvault-input.XXXXXX)"
trap 'rm -rf -- "$work"' EXIT
cd "$root"
xcrun swiftc -swift-version 6 -warnings-as-errors -D DEBUG -D DEV_VAULT_HOST_TEST \
  ios/DuoVault/Features/DevVault/DevVaultInput.swift tools/mobile/vault_input_host.swift -o "$work/check"
"$work/check"
