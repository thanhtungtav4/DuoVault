#!/usr/bin/env bash
# Fuzz có dẫn hướng độ phủ (libFuzzer) cho mọi bộ đọc định dạng ứng viên, chỉ dữ
# liệu giả. Dùng đúng toolchain của repo: không cần nightly hay cargo-fuzz.
#   bash tools/core/fuzz.sh [giây mỗi target=60] [target...]
# Không có ASan: lõi cấm `unsafe`, thứ cần bắt là panic, tràn số và nhận nhầm.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root/core/fuzz"
seconds="${1:-60}"
[[ "$seconds" =~ ^[1-9][0-9]*$ ]] || { echo 'Seconds must be a positive integer' >&2; exit 2; }
shift || true
targets=("$@")
((${#targets[@]})) || targets=(parser unseal manifest rollback grant transfer ring)
host="$(rustc -vV | sed -n 's/^host: //p')"
work="$(mktemp -d "${TMPDIR:-/tmp}/duovault-fuzz.XXXXXX")"
python3 seed_corpus.py "$work/seeds"
export RUSTFLAGS="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares"
# Lấy phiên bản thư viện từ lockfile của app; cargo chỉ thêm phần của libFuzzer.
cp "$root/Cargo.lock" Cargo.lock
cargo metadata --format-version 1 >/dev/null
python3 - "$root/Cargo.lock" Cargo.lock <<'PY'
import sys, tomllib
def packages(path):
    with open(path, "rb") as file:
        return {(p["name"], p["version"], p.get("checksum")) for p in tomllib.load(file)["package"]}
new = {name for name, _, _ in packages(sys.argv[2]) - packages(sys.argv[1])}
extra = new - {"duovault-core-fuzz", "libfuzzer-sys", "arbitrary", "jobserver"}
sys.exit(f"Fuzz would test other library versions than the app: {sorted(extra)}" if extra else 0)
PY
# --target để cờ đo độ phủ không lọt vào build script và proc-macro.
cargo build --release --locked --target "$host" --bins
bin="${CARGO_TARGET_DIR:-target}/$host/release"
pids=()
for target in "${targets[@]}"; do
  mkdir -p "$work/corpus/$target" "$work/crash/$target"
  "$bin/$target" -max_total_time="$seconds" -rss_limit_mb=2048 -timeout=20 -max_len=8192 \
    -print_final_stats=1 -artifact_prefix="$work/crash/$target/" \
    "$work/corpus/$target" "$work/seeds/$target" >"$work/$target.log" 2>&1 &
  pids+=("$!")
done
failed=0
for i in "${!targets[@]}"; do
  target="${targets[$i]}"
  if wait "${pids[$i]}"; then state=PASS; else { state=FAIL; failed=1; }; fi
  runs="$(sed -n 's/^stat::number_of_executed_units: *//p' "$work/$target.log")"
  first="$(sed -n 's/.*INITED cov: \([0-9]*\).*/\1/p' "$work/$target.log" | head -1)"
  last="$(sed -n 's/.* cov: \([0-9]*\).*/\1/p' "$work/$target.log" | tail -1)"
  # Độ phủ rỗng nghĩa là cờ đo không có tác dụng: đó là chạy mù, không phải đạt.
  [[ "${last:-0}" -gt 0 && "${runs:-0}" -gt 0 ]] || { state=FAIL; failed=1; }
  printf '%s %-9s runs=%s cov=%s->%s\n' "$state" "$target" "${runs:-0}" "${first:-0}" "${last:-0}"
done
if ((failed)); then
  echo "Logs and crashing inputs kept in $work" >&2
  exit 1
fi
rm -rf -- "$work"
