#!/usr/bin/env python3
"""Sinh/cập nhật docs/process/ac-traceability.md từ bảng AC ở spec §17.

Giữ nguyên các cột Issue, Test, Trạng thái đã điền tay khi chạy lại.
Chạy: python3 tools/docs/gen_ac_matrix.py
"""
import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SPEC = os.path.join(ROOT, "spec", "spec-ung-dung-ket-anh-video.md")
OUT = os.path.join(ROOT, "docs", "process", "ac-traceability.md")

# Kế hoạch §5, Giai đoạn 3.
MILESTONES = {
    "M1": "01-03,25,26,51,56,59,69",
    "M2": "04-07,12,13,19,21,22,36,37,39,43-45,52,53,63,65,67,68",
    "M3": "08-11,14-17,20,23,27,38,40-42,46-50,57,60-62,64,66",
    "M4": "18,24,28-35,54,55,58",
}


def expand(spec):
    out = set()
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            out.update(range(int(a), int(b) + 1))
        else:
            out.add(int(part))
    return out


def main():
    ms = {}
    for m, s in MILESTONES.items():
        for n in expand(s):
            if n in ms:
                raise SystemExit(f"AC-{n:02d} nằm ở cả {ms[n]} và {m}")
            ms[n] = m

    rows = []
    with open(SPEC, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"\|\s*AC-(\d+)\s*\|\s*([^|]+?)\s*\|", line)
            if m:
                rows.append((int(m.group(1)), m.group(2)))

    existing = {}
    if os.path.exists(OUT):
        with open(OUT, encoding="utf-8") as f:
            for line in f:
                m = re.match(r"\|\s*AC-(\d+)\s*\|(?:[^|]*\|){2}\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|", line)
                if m:
                    existing[int(m.group(1))] = m.group(2, 3, 4)

    missing = sorted(set(ms) - {n for n, _ in rows})
    unmapped = sorted({n for n, _ in rows} - set(ms))
    if missing or unmapped:
        raise SystemExit(f"Lệch giữa spec và bảng mốc: thiếu trong spec {missing}, chưa gán mốc {unmapped}")

    lines = [
        "# Ma trận truy vết tiêu chí nghiệm thu (AC)",
        "",
        "Sinh từ spec §17 bằng `python3 tools/docs/gen_ac_matrix.py`; mốc lấy theo kế hoạch §5.",
        "Cột Issue, Test, Trạng thái điền tay và được giữ lại khi chạy lại script.",
        "",
        "- **Issue:** số issue GitHub thực hiện AC (ví dụ `#12`).",
        "- **Test:** đường dẫn tới test tự động kiểm chứng AC.",
        "- **Trạng thái:** `—` chưa bắt đầu · `đang làm` · `có test` · `đạt` (chạy đạt trên bản build của mốc).",
        "",
        "Cổng G4 yêu cầu mọi dòng ở trạng thái `đạt`.",
        "",
        "| AC | Mốc | Tình huống | Issue | Test | Trạng thái |",
        "|---|---|---|---|---|---|",
    ]
    for n, title in sorted(rows):
        issue, test, status = existing.get(n, ("", "", "—"))
        lines.append(f"| AC-{n:02d} | {ms[n]} | {title} | {issue} | {test} | {status or '—'} |")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"{len(rows)} AC -> {os.path.relpath(OUT, ROOT)}")


if __name__ == "__main__":
    main()
