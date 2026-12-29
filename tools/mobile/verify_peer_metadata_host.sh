#!/usr/bin/env bash
# Real TCP metadata only; host Swift, disposable PG17 and fixture-bound actors.
# No simulator, Mailpit/native OTP HTTP, image exchange or production proof claim.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "$(uname -s)" != Darwin ]]; then
  echo "Swift macOS host toolchain required; unrun" >&2
  exit 1
fi
work="$(mktemp -d /tmp/duetvault-peer.XXXXXX)"
trap 'rm -rf -- "$work"' EXIT
cd "$root"
xcrun swiftc -swift-version 6 -warnings-as-errors -D DEBUG -D DEV_PEER_HOST_TEST \
  ios/DuoVault/Features/DevPeer/DevPeerState.swift \
  ios/DuoVault/Features/DevPeer/DevPeerReadClient.swift \
  tools/mobile/peer_metadata_host.swift -o "$work/dev-peer-metadata-host"
DUETVAULT_PEER_HOST_BIN="$work/dev-peer-metadata-host" python3 -Bu tools/db/test_pg17.py --peer-host-tests
