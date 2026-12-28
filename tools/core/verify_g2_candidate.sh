#!/usr/bin/env bash
# Local, fake-data G2 candidate evidence. No installation or network actions.
# An omitted native runtime/formal proof is reported, not silently counted.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
mode="${1:-host}"
case "$mode" in
  host|formal) ;;
  ios) [[ "${2:-}" =~ ^[A-Fa-f0-9-]{36}$ ]] || { echo 'Supply booted simulator UUID' >&2; exit 2; } ;;
  android) ;;
  *) echo 'Usage: verify_g2_candidate.sh [host|formal|ios UUID|android]' >&2; exit 2 ;;
esac
export CARGO_NET_OFFLINE=true
export PROPTEST_RNG_SEED=9018072000508367333
printf 'Git snapshot: %s\n' "$(git rev-parse HEAD)"
git status --short
rustc --version
python3 -c 'import cryptography; from cryptography.hazmat.backends.openssl.backend import backend; print("Vector generator:", cryptography.__version__, backend.openssl_version_text())'
python3 core/test-vectors/generate_vault_crypto_v1.py --check
python3 core/test-vectors/generate_vault_store_v1.py --check
python3 tools/core/verify_candidate_models.py --check
cargo test --locked -p duovault-vault-crypto -p duovault-vault-store -p duovault-vault-dev -p duovault-core -p duovault-server-digest
printf 'PASS: shared vectors and candidate-format tests (host)\n'
case "$mode" in
  ios|android)
    target=aarch64-apple-ios-sim
    if [[ "$mode" == android ]]; then target=x86_64-linux-android; fi
    # The existing runtime runner calls rustup target add. Require an
    # installed target before invoking it; never download it from this script.
    [[ -d "$(rustc --print sysroot)/lib/rustlib/$target/lib" ]] ||
      { echo "UNRUN: Rust target $target is not installed" >&2; exit 2; }
    bash tools/mobile/verify_core_crypto.sh "$target" "${2:-}"
    ;;
  formal)
    python3 tools/core/verify_candidate_models.py
    echo 'Review every lemma and reachable trace in the prover output; do not infer a gate from exit status.'
    ;;
  host) echo 'UNRUN by this command: iOS, Android, Tamarin model. No G2 verdict.' ;;
esac
