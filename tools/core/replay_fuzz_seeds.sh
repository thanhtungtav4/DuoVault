#!/usr/bin/env bash
# Bounded stable-host replay only. Never installs/downloads a toolchain or engine.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
corpus="$(mktemp -d "${TMPDIR:-/tmp}/duovault-fuzz-replay.XXXXXX")"
trap 'rm -rf -- "$corpus"' EXIT
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1
python3 core/fuzz/seed_corpus.py "$corpus"
DUETVAULT_REPLAY_CORPUS="$corpus" cargo test --locked --offline -p duovault-vault-crypto --test fuzz_seed_replay
