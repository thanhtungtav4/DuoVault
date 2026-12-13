#!/usr/bin/env bash
# Cảnh báo khi PR vượt ~400 dòng thay đổi (CONTRIBUTING §4).
# Bỏ qua file sinh ra: .docx, mockup HTML, ma trận AC, lockfile.
set -euo pipefail
base="${1:?base sha}"; head="${2:?head sha}"; limit="${3:-400}"
changed=$(git diff --numstat "$base...$head" -- . \
  ':(exclude)*.docx' ':(exclude)design/mockup/*.html' ':(exclude)design/mockup/v1/*.html' \
  ':(exclude)docs/process/ac-traceability.md' ':(exclude)*.lock' ':(exclude)**/Package.resolved' \
  | awk '$1 != "-" { s += $1 + $2 } END { print s + 0 }')
echo "Changed lines (excluding generated files): $changed"
if [ "$changed" -gt "$limit" ]; then
  echo "::warning::PR changes $changed lines (> $limit). Consider splitting it, or explain why in the description."
fi
