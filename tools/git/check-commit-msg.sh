#!/usr/bin/env bash
# Kiểm tra dòng đầu commit theo Conventional Commits (CONTRIBUTING §3).
set -euo pipefail
msg_file="${1:?path to commit message file}"
first=$(head -n1 "$msg_file")
case "$first" in Merge\ *|Revert\ *|fixup!\ *|squash!\ *) exit 0 ;; esac
re='^(feat|fix|refactor|perf|test|docs|build|ci|chore|security)(\([a-z0-9-]+\))?!?: .{1,72}$'
if ! printf '%s' "$first" | grep -Eq "$re"; then
  echo "Commit message must follow Conventional Commits, e.g. 'feat(core): add stream AEAD'." >&2
  echo "Got: $first" >&2
  exit 1
fi
