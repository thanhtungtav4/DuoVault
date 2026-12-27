#!/usr/bin/env bash
# S8 branch only, ephemeral standard GitHub runner.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${GITHUB_REF_NAME:-}" == spike/s8-native-package ]]
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
out="${RUNNER_TEMP:?}/duovault-s8-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}"
mkdir "$out"
export CARGO_TARGET_DIR="$out/rust-target"
rustc --version
cargo --version
[[ $(rustc --version) == "rustc 1.90.0 "* ]]
expected=$(cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import json,sys; p=[p for p in json.load(sys.stdin)["packages"] if p["name"]=="duovault-core"]; assert len(p)==1; print(p[0]["version"])')
printf 'Expected core version %s\n' "$expected"
[[ "$expected" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
tree() {
  local target=$1
  cargo tree --locked -p duovault-core --target "$target" --edges normal,build,dev > "$out/tree-$target.txt"
  cat "$out/tree-$target.txt"
  if grep -q 'duovault-server-digest' "$out/tree-$target.txt"; then
    echo "Server digest in $target graph" >&2; return 1
  fi
  grep -q 'uniffi v0.29.5' "$out/tree-$target.txt"
}
timed() {
  local label=$1; shift
  echo "BEGIN timing $label"
  /usr/bin/time -p "$@"
  echo "END timing $label"
}
tree all
timed host-build cargo build --locked -p duovault-core -p uniffi-bindgen
cargo test --locked -p duovault-core
bindgen="$CARGO_TARGET_DIR/debug/uniffi-bindgen"
