#!/usr/bin/env bash
# Kiểm tra dòng đầu commit theo Conventional Commits (CONTRIBUTING §3).
set -euo pipefail
# Không nhận đối số từ lefthook vì đường dẫn có dấu cách bị tách; đọc thẳng tệp của git.
msg_file="${1:-$(git rev-parse --git-path COMMIT_EDITMSG)}"
first=$(head -n1 "$msg_file")
case "$first" in Merge\ *|Revert\ *|fixup!\ *|squash!\ *) exit 0 ;; esac
re='^(feat|fix|refactor|perf|test|docs|build|ci|chore|security)(\([a-z0-9-]+\))?!?: .{1,72}$'
if ! printf '%s' "$first" | grep -Eq "$re"; then
  echo "Commit message must follow Conventional Commits, e.g. 'feat(core): add stream AEAD'." >&2
  echo "Got: $first" >&2
  exit 1
fi
