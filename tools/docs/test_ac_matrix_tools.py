#!/usr/bin/env python3
"""Test cho gen_ac_matrix.py và check_ac_matrix.py.

Chạy: python3 -m unittest discover -s tools/docs -p 'test_*.py'
"""
import datetime
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_ac_matrix as checker
import gen_ac_matrix as gen

ROOT = gen.ROOT
CITATION = (
    "`backend/domain/src/invite.rs::join_limit_rejection_does_not_consume_invite` "
    "(vượt hạn mức bị từ chối trước khi chấp nhận)"
)


def spec_rows():
    with open(gen.SPEC, encoding="utf-8") as f:
        return gen.parse_spec(f.read())


def real_matrix():
    with open(gen.OUT, encoding="utf-8") as f:
        return f.read()


def mutate_row(text, ac, fn):
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.startswith(f"| AC-{ac:02d} |"):
            cells = checker.split_cells(line)
            fn(cells)
            lines[i] = "| " + " | ".join(cells) + " |"
            return "\n".join(lines) + "\n"
    raise AssertionError(f"không thấy hàng AC-{ac:02d}")


def mutate_cell(text, ac, index, value):
    """Đặt đúng một ô của hàng AC (thay lambda __setitem__ lặp lại)."""
    return mutate_row(text, ac, lambda c: c.__setitem__(index, value))


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, *args], capture_output=True, text=True, check=True
    ).stdout.strip()


class GeneratorRoundTrip(unittest.TestCase):
    def test_render_twice_is_idempotent_and_keeps_manual_and_appendix(self):
        manual, appendix = gen.parse_existing(real_matrix())
        once = gen.render(spec_rows(), manual, appendix)
        manual2, appendix2 = gen.parse_existing(once)
        twice = gen.render(spec_rows(), manual2, appendix2)
        self.assertEqual(once, twice)
        self.assertEqual(manual, manual2)
        self.assertEqual(appendix, appendix2)
        self.assertIn("## Phụ lục B1–B6", twice)

    def test_count_line_computed_from_statuses(self):
        manual, appendix = gen.parse_existing(real_matrix())
        rendered = gen.render(spec_rows(), manual, appendix)
        errors, counts = checker.check(rendered, ROOT)
        self.assertEqual(errors, [])
        self.assertEqual(sum(counts.values()), 69)

    def test_count_line_counts_rendered_statuses(self):
        self.assertEqual(
            gen.count_line(["—", "—", "đạt", "domain-một-phần"]),
            "Đếm trạng thái: domain-phủ-chính 0 · domain-một-phần 1 · "
            "— 2 · có test 0 · đạt 1 (tổng 4).",
        )

    def test_render_rejects_manual_missing_ac_key(self):
        manual, appendix = gen.parse_existing(real_matrix())
        del manual[3]
        with self.assertRaises(SystemExit):
            gen.render(spec_rows(), manual, appendix)

    def test_render_rejects_manual_extra_ac_key(self):
        manual, appendix = gen.parse_existing(real_matrix())
        manual[70] = ("", "", "x", "G1", "—")
        with self.assertRaises(SystemExit):
            gen.render(spec_rows(), manual, appendix)

    def test_render_rejects_status_outside_enum(self):
        manual, appendix = gen.parse_existing(real_matrix())
        for bad in ("đang làm", ""):
            broken = dict(manual)
            issue, test, rest, blocker, _status = broken[24]
            broken[24] = (issue, test, rest, blocker, bad)
            with self.assertRaises(SystemExit, msg=f"trạng thái {bad!r} phải bị từ chối"):
                gen.render(spec_rows(), broken, appendix)


class GeneratorRejectsSilentLoss(unittest.TestCase):
    """F5/F6: trùng AC, nội dung lạ, heading biến thể, symlink, ghi nguyên tử."""

    def test_duplicate_manual_ac_rejected(self):
        text = real_matrix()
        row = next(l for l in text.splitlines() if l.startswith("| AC-24 |"))
        with self.assertRaises(SystemExit):
            gen.parse_existing(text.replace(row, row + "\n" + row))

    def test_duplicate_spec_ac_rejected(self):
        with self.assertRaises(SystemExit):
            gen.parse_spec("| AC-01 | Một |\n| AC-01 | Hai |\n")

    def test_unknown_content_between_table_and_appendix_rejected(self):
        text = real_matrix().replace(
            "\n## Phụ lục B1–B6", "\nGhi chú lạ không được xóa âm thầm.\n\n## Phụ lục B1–B6"
        )
        with self.assertRaises(SystemExit):
            gen.parse_existing(text)

    def test_unknown_header_prose_rejected(self):
        text = real_matrix().replace(
            "Đếm trạng thái:", "Tuyên bố lạ trong header.\n\nĐếm trạng thái:", 1
        )
        with self.assertRaises(SystemExit):
            gen.parse_existing(text)

    def test_appendix_heading_variant_rejected_not_deleted(self):
        for variant in ("### Phụ lục B1–B6", "##Phụ lục B1–B6", "##  Phụ lục B1–B6",
                        "## Phụ lục", "# Phụ lục B1–B6"):
            text = real_matrix().replace("## Phụ lục B1–B6", variant)
            with self.assertRaises(SystemExit, msg=variant):
                gen.parse_existing(text)

    def test_main_refuses_checker_red_and_keeps_old_file(self):
        # Ma trận đúng cấu trúc nhưng trích dẫn bịa: generator phải từ chối
        # ghi và file cũ giữ nguyên từng byte.
        broken = mutate_row(real_matrix(), 24, lambda c: c.__setitem__(
            4, "`backend/domain/src/invite.rs::test_khong_ton_tai_xyz` "
               "(mệnh đề bịa đủ dài để qua độ dài)"))
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            out = os.path.join(tmp, "ac.md")
            with open(out, "w", encoding="utf-8") as f:
                f.write(broken)
            old_out = gen.OUT
            gen.OUT = out
            try:
                with self.assertRaises(SystemExit):
                    gen.main()
            finally:
                gen.OUT = old_out
            with open(out, encoding="utf-8") as f:
                self.assertEqual(f.read(), broken)
            self.assertEqual(os.listdir(tmp), ["ac.md"])  # không sót file tạm

    def test_main_rejects_symlink_out_and_spec(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            for label in ("OUT", "SPEC"):
                link = os.path.join(tmp, label.lower() + ".md")
                os.symlink(gen.OUT if label == "OUT" else gen.SPEC, link)
                old = getattr(gen, label)
                setattr(gen, label, link)
                try:
                    with self.assertRaises(SystemExit, msg=label):
                        gen.main()
                finally:
                    setattr(gen, label, old)

    def test_write_atomic_replaces_and_leaves_no_temp(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = os.path.join(tmp, "x.md")
            gen.write_atomic(path, "một\n")
            gen.write_atomic(path, "hai\n")
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "hai\n")
            self.assertEqual(os.listdir(tmp), ["x.md"])


class CheckerAcceptsRealMatrix(unittest.TestCase):
    def test_real_matrix_green(self):
        errors, counts = checker.check(real_matrix(), ROOT)
        self.assertEqual(errors, [])
        self.assertEqual(counts.get("có test", 0), 0)
        self.assertEqual(counts.get("đạt", 0), 0)

    def test_pv_blocker_on_relay_rows_and_ac61_scope(self):
        rows = {}
        for line in real_matrix().splitlines():
            if line.startswith("| AC-"):
                cells = checker.split_cells(line)
                rows[cells[0]] = cells
        for ac in ("AC-33", "AC-34", "AC-35", "AC-37"):
            self.assertIn("PV", checker.blocker_codes(rows[ac][6]), ac)
        # AC-61: mệnh đề con được đỡ ghi rõ, Notify trái H4 không tính bằng chứng.
        self.assertIn("mệnh đề con được đỡ", rows["AC-61"][4])
        self.assertIn("KHÔNG tính bằng chứng", rows["AC-61"][5])
        self.assertIn("H4", rows["AC-61"][5])
        self.assertEqual(rows["AC-61"][7], "domain-một-phần")

    def test_citation_stats_line_published(self):
        rows, errors = checker.parse_rows(real_matrix())
        self.assertEqual(errors, [])
        stats = checker.citation_stats(rows)
        self.assertIn(
            f"tổng {stats['total']} · duy nhất {stats['unique']} · "
            f"lượt dùng lại {stats['reuse_turns']}",
            real_matrix(),
        )
        self.assertGreater(stats["reuse_turns"], 0)


class CheckerRejectsOverclaim(unittest.TestCase):
    def check_errors(self, text, root=ROOT):
        errors, _ = checker.check(text, root)
        self.assertTrue(errors, "checker phải đỏ với fixture âm")
        return errors

    def test_fake_test_name_rejected(self):
        def break_it(cells):
            cells[4] = ("`backend/domain/src/invite.rs::test_khong_ton_tai_xyz` "
                        "(mệnh đề bịa đủ dài để qua độ dài)")
            cells[7] = "domain-một-phần"
        errors = self.check_errors(mutate_row(real_matrix(), 1, break_it))
        self.assertTrue(any("AC-01" in e and "không phải" in e for e in errors))

    def test_bare_dat_without_evidence_rejected(self):
        errors = self.check_errors(
            mutate_cell(real_matrix(), 24, 7, "đạt"))
        self.assertTrue(any("AC-24" in e and "bằng chứng" in e for e in errors))

    def test_bare_co_test_without_evidence_rejected(self):
        errors = self.check_errors(
            mutate_cell(real_matrix(), 24, 7, "có test"))
        self.assertTrue(any("AC-24" in e for e in errors))

    def test_domain_row_missing_blocker_rejected(self):
        errors = self.check_errors(
            mutate_cell(real_matrix(), 24, 6, ""))
        self.assertTrue(any("AC-24" in e and "Chặn" in e for e in errors))

    def test_domain_row_missing_rest_rejected(self):
        errors = self.check_errors(
            mutate_cell(real_matrix(), 24, 5, ""))
        self.assertTrue(any("AC-24" in e and "Phần còn thiếu" in e for e in errors))

    def test_duplicate_ac_rejected(self):
        text = real_matrix()
        row = next(l for l in text.splitlines() if l.startswith("| AC-24 |"))
        errors = self.check_errors(text.replace(row, row + "\n" + row))
        self.assertTrue(any("trùng" in e for e in errors))

    def test_dash_row_with_citation_rejected(self):
        def break_it(cells):
            cells[4] = CITATION
        errors = self.check_errors(mutate_row(real_matrix(), 1, break_it))
        self.assertTrue(any("AC-01" in e for e in errors))

    def test_unknown_status_rejected(self):
        errors = self.check_errors(
            mutate_cell(real_matrix(), 24, 7, "đang làm"))
        self.assertTrue(any("enum" in e for e in errors))

    def test_header_count_mismatch_rejected(self):
        text = real_matrix().replace("domain-phủ-chính 27", "domain-phủ-chính 28", 1)
        if text == real_matrix():
            text = real_matrix().replace("(tổng 69)", "(tổng 70)", 1)
        errors = self.check_errors(text)
        self.assertTrue(any("không khớp" in e for e in errors))

    # --- F3 ---
    def test_phu_chinh_needs_two_citations(self):
        def break_it(cells):
            cells[4] = CITATION  # một trích dẫn nhưng giữ phủ-chính
        errors = self.check_errors(mutate_row(real_matrix(), 24, break_it))
        self.assertTrue(any("AC-24" in e and "2–3" in e for e in errors))

    def test_domain_row_without_g1_rejected(self):
        errors = self.check_errors(mutate_cell(real_matrix(), 24, 6, "TB thiết bị/mobile"))
        self.assertTrue(any("AC-24" in e and "G1" in e for e in errors))

    def test_negated_blocker_not_counted(self):
        for blocker in ("không còn G1", "G1 đã xong", "không bị chặn G1 hay PV",
                        "không còn chặn: G1, PV"):
            errors = self.check_errors(mutate_cell(real_matrix(), 24, 6, blocker))
            self.assertTrue(any("AC-24" in e and "Chặn" in e for e in errors), blocker)
        # Phủ định một mã, mã khác còn hiệu lực thì qua phần chặn.
        errors, _ = checker.check(mutate_cell(real_matrix(), 24, 6, "không còn TB; G1 persistence/API"), ROOT)
        self.assertFalse(any("AC-24" in e and "Chặn" in e for e in errors), errors)

    def test_short_clause_and_rest_rejected(self):
        def short_clause(cells):
            cells[4] = CITATION.split(" (")[0] + " (ngắn); " + CITATION
        errors = self.check_errors(mutate_row(real_matrix(), 24, short_clause))
        self.assertTrue(any("AC-24" in e and "mệnh đề" in e and "quá ngắn" in e
                            for e in errors))
        errors = self.check_errors(mutate_cell(real_matrix(), 24, 5, "còn thiếu ít"))
        self.assertTrue(any("AC-24" in e and "quá ngắn" in e for e in errors))

    def test_invisible_characters_rejected(self):
        for ch in ("\u200b", "\u202e", "\ufeff", "\u00ad"):
            text = mutate_row(real_matrix(), 24,
                              lambda c, ch=ch: c.__setitem__(5, c[5] + ch))
            errors = self.check_errors(text)
            self.assertTrue(any("vô hình" in e for e in errors), repr(ch))

    def test_citation_format_strict(self):
        bad_cells = [
            "`backend/domain/src/invite.rs::join_limit_rejection_does_not_consume_invite`",
            CITATION + " chữ thừa tuyên bố đạt",
            "xem " + CITATION,
            CITATION.replace("` (", "`  ("),
        ]
        for bad in bad_cells:
            errors = self.check_errors(mutate_cell(real_matrix(), 24, 4, bad))
            self.assertTrue(any("AC-24" in e for e in errors), bad)

    def test_blocker_without_code_rejected(self):
        for blocker in ("chờ việc khác", "G10 không phải mã", "g1 chữ thường"):
            errors = self.check_errors(mutate_cell(real_matrix(), 24, 6, blocker))
            self.assertTrue(any("AC-24" in e and "Chặn" in e for e in errors), blocker)

    def test_duplicate_citation_in_row_rejected(self):
        def break_it(cells):
            cells[4] = CITATION + "; " + CITATION
        errors = self.check_errors(mutate_row(real_matrix(), 24, break_it))
        self.assertTrue(any("AC-24" in e and "trùng" in e and "trong hàng" in e
                            for e in errors))

    # --- F4 ---
    def test_issue_format(self):
        for issue in ("12", "#abc", "issue 12", "#12 #13", "#"):
            errors = self.check_errors(mutate_cell(real_matrix(), 24, 3, issue))
            self.assertTrue(any("AC-24" in e and "Issue" in e for e in errors), issue)
        errors, _ = checker.check(mutate_cell(real_matrix(), 24, 3, "#12"), ROOT)
        self.assertFalse(any("Issue" in e for e in errors), errors)

    def test_ac_like_malformed_line_rejected(self):
        for junk in ("| AC-1 | M4 | Hàng một chữ số |  |  | x | G1 | — |",
                     "| **AC-24** | M4 | Hàng bôi đậm |  |  | x | G1 | — |",
                     "| ac-24 | M4 | Hàng chữ thường |  |  | x | G1 | — |",
                     "| AC–24 | M4 | Hàng gạch en |  |  | x | G1 | — |"):
            errors = self.check_errors(real_matrix() + junk + "\n")
            self.assertTrue(any("giống hàng AC" in e for e in errors), junk)

    def test_duplicate_count_line_rejected(self):
        line = next(l for l in real_matrix().splitlines()
                    if l.startswith("Đếm trạng thái:"))
        errors = self.check_errors(real_matrix().replace(line, line + "\n" + line))
        self.assertTrue(any("đúng một dòng đếm" in e for e in errors))

    def test_stats_line_mismatch_rejected(self):
        text = real_matrix()
        stats = checker.citation_stats(checker.parse_rows(text)[0])
        broken = text.replace(f"tổng {stats['total']} ·", f"tổng {stats['total'] + 1} ·")
        errors = self.check_errors(broken)
        self.assertTrue(any("Thống kê trích dẫn" in e for e in errors))

    def test_prose_and_appendix_claims_rejected(self):
        claims = [
            "G4 đã tick xong.",
            "Cổng G4: đạt.",
            "Đạt 69/69.",
            "Tất cả AC đã đạt.",
            "AC-24 đã đạt trên build thật.",
            "- [x] G4",
            "Trạng thái: đạt",
            "Tick G4 xong.",
            "G4 xong.",
            "G4: xong.",
            "Đã xong G4.",
            "Cổng G4 xong rồi.",
            "Đạt cổng G4 rồi.",
            "G4 passed.",
            "Gate G4 complete.",
            "AC-61: đạt.",
            "Gate G4 is done.",
            "G4 green.",
            "AC-61/G4 is achieved.",
            "AC-61 hoàn tất.",
            "G4 hoàn tất.",
            "AC-61 passed.",
            "AC-61 complete.",
            "AC-61 đã hoàn thành.",
            "AC-61 xong.",
            "G4 finished.",
            "AC-61 achieved.",
            "AC-61 done.",
            "AC-61 hoàn thành.",
            "AC-61 finished.",
            "AC-61 met.",
            "AC-61 satisfied.",
            "AC-61 is finished.",
            # Động từ trước AC cũng là tuyên bố.
            "Hoàn tất AC-61.",
            "Achieved AC-61.",
            "Hoàn thành AC-61.",
            "Đã hoàn tất AC-61.",
            "Finished AC-61.",
            "Met AC-61.",
            "Satisfied AC-61.",
            # Phủ định ở xa, không sát động từ, không che tuyên bố.
            "Không chỉ AC-61 hoàn tất.",
            "Chưa kể AC-61 đã hoàn tất.",
            "Không chỉ G4 hoàn tất.",
            "Chưa kể G4 đã hoàn tất.",
            "Không chỉ G4 đạt.",
            "G4 met.",
            "G4 satisfied.",
            # fulfilled/hoàn thiện cũng là tuyên bố đạt (AC và G4).
            "AC-61 fulfilled.",
            "AC-61 đã hoàn thiện.",
            "G4 fulfilled.",
            "G4 đã hoàn thiện.",
            # Động từ trước AC/G4 cũng là tuyên bố.
            "Fulfilled AC-61.",
            "Hoàn thiện AC-61.",
            "Fulfilled G4.",
            "Hoàn thiện G4.",
            # Phủ định ở xa không che fulfilled/hoàn thiện.
            "Không chỉ AC-61 đã hoàn thiện.",
            "Không chỉ AC-61 fulfilled.",
            "Không chỉ G4 đã hoàn thiện.",
            "Không chỉ G4 fulfilled.",
            # hoàn chỉnh / đã thông qua / đã nghiệm thu / finalized|finalised
            # / green/xanh (AC) + xanh (G4) / ticked cũng là tuyên bố.
            "AC-61 hoàn chỉnh.",
            "G4 hoàn chỉnh.",
            "Hoàn chỉnh AC-61.",
            "Hoàn chỉnh G4.",
            "AC-61 đã thông qua.",
            "G4 đã thông qua.",
            "Đã thông qua AC-61.",
            "Đã thông qua G4.",
            "AC-61 đã nghiệm thu.",
            "G4 đã nghiệm thu.",
            "Đã nghiệm thu AC-61.",
            "Đã nghiệm thu G4.",
            "AC-61 finalized.",
            "AC-61 finalised.",
            "G4 finalized.",
            "G4 finalised.",
            "Finalized AC-61.",
            "Finalised G4.",
            "AC-61 green.",
            "AC-61 xanh.",
            "G4 xanh.",
            "Green AC-61.",
            "Xanh AC-61.",
            "Xanh G4.",
            "AC-61 ticked.",
            "G4 ticked.",
            "Ticked AC-61.",
            "Ticked G4.",
            # Phủ định ở xa không che các cụm trên.
            "Không chỉ AC-61 hoàn chỉnh.",
            "Không chỉ G4 hoàn chỉnh.",
            "Không chỉ AC-61 đã thông qua.",
            "Chưa kể G4 đã thông qua.",
            "Không chỉ AC-61 đã nghiệm thu.",
            "Chưa kể G4 đã nghiệm thu.",
            "Không chỉ AC-61 finalized.",
            "Không chỉ G4 finalised.",
            "Không chỉ AC-61 green.",
            "Không chỉ AC-61 xanh.",
            "Không chỉ G4 xanh.",
            "Không chỉ AC-61 ticked.",
            "Không chỉ G4 ticked.",
            # đã được/được/thông qua rồi/nghiệm thu rồi và đã/được tick
            # cũng là tuyên bố (AC và G4, cả động từ trước AC/G4).
            "AC-61 đã được thông qua.",
            "AC-61 được thông qua.",
            "AC-61 thông qua rồi.",
            "G4 đã được thông qua.",
            "G4 được thông qua.",
            "G4 thông qua rồi.",
            "Đã được thông qua AC-61.",
            "Được thông qua AC-61.",
            "Thông qua rồi AC-61.",
            "Đã được thông qua G4.",
            "Được thông qua G4.",
            "Thông qua rồi G4.",
            "AC-61 đã được nghiệm thu.",
            "AC-61 được nghiệm thu.",
            "AC-61 nghiệm thu rồi.",
            "G4 đã được nghiệm thu.",
            "G4 được nghiệm thu.",
            "G4 nghiệm thu rồi.",
            "Đã được nghiệm thu AC-61.",
            "Được nghiệm thu AC-61.",
            "Nghiệm thu rồi AC-61.",
            "Đã được nghiệm thu G4.",
            "Được nghiệm thu G4.",
            "Nghiệm thu rồi G4.",
            "AC-61 đã tick.",
            "AC-61 được tick.",
            "AC-61 đã được tick.",
            "G4 được tick.",
            "Đã tick AC-61.",
            "Được tick AC-61.",
            "Được tick G4.",
            # Phủ định ở xa không che các cụm trên.
            "Không chỉ AC-61 đã được thông qua.",
            "Chưa kể G4 được thông qua.",
            "Không chỉ AC-61 thông qua rồi.",
            "Chưa kể G4 đã được nghiệm thu.",
            "Không chỉ AC-61 được nghiệm thu.",
            "Chưa kể G4 nghiệm thu rồi.",
            "Không chỉ AC-61 đã tick.",
            "Chưa kể G4 được tick.",
            # tick rồi / thông qua|nghiệm thu|tick được rồi cũng là
            # tuyên bố (AC và G4, cả động từ trước AC/G4).
            "AC-61 tick rồi.",
            "G4 tick rồi.",
            "Tick rồi AC-61.",
            "Tick rồi G4.",
            "AC-61 thông qua được rồi.",
            "AC-61 nghiệm thu được rồi.",
            "AC-61 tick được rồi.",
            "G4 thông qua được rồi.",
            "G4 nghiệm thu được rồi.",
            "G4 tick được rồi.",
            "Thông qua được rồi AC-61.",
            "Nghiệm thu được rồi G4.",
            "Tick được rồi AC-61.",
            "Tick được rồi G4.",
            # \s+ giữa các âm tiết không lách được: thông\s+qua,
            # nghiệm\s+thu, hoàn\s+thành/tất/thiện/chỉnh.
            "AC-61 đã  thông\tqua.",
            "G4 đã nghiệm  thu.",
            "Đã thông  qua AC-61.",
            "Đã nghiệm\tthu G4.",
            "AC-61 thông  qua rồi.",
            "G4 nghiệm\tthu được rồi.",
            "AC-61 hoàn  thành.",
            "G4 hoàn\t tất.",
            "Hoàn  thiện AC-61.",
            "G4 hoàn   chỉnh.",
            # Chèn giới hạn phó từ/tác nhân giữa trợ từ và động từ
            # (và giữa động từ với "rồi") vẫn là tuyên bố.
            "AC-61 đã chính thức thông qua.",
            "G4 đã chính thức thông qua.",
            "Đã chính thức thông qua AC-61.",
            "Đã chính thức thông qua G4.",
            "AC-61 được chính thức nghiệm thu.",
            "G4 được chính thức nghiệm thu.",
            "Được chính thức nghiệm thu AC-61.",
            "Được chính thức nghiệm thu G4.",
            "AC-61 được chính thức tick.",
            "G4 được chính thức tick.",
            "Được chính thức tick AC-61.",
            "Được chính thức tick G4.",
            "AC-61 đã được hội đồng nghiệm thu.",
            "G4 đã được hội đồng nghiệm thu.",
            "Đã được hội đồng nghiệm thu AC-61.",
            "Đã được hội đồng nghiệm thu G4.",
            "AC-61 được Smith tick.",
            "G4 được Smith tick.",
            "Được Smith tick AC-61.",
            "Được Smith tick G4.",
            "AC-61 thông qua chính thức rồi.",
            "G4 thông qua chính thức rồi.",
            "Thông qua chính thức rồi AC-61.",
            "Thông qua chính thức rồi G4.",
            # Khe động từ-rồi: tối đa hai phó từ whitelist, "được"
            # đứng trước hoặc sau cụm phó từ, vẫn là tuyên bố.
            "AC-61 thông qua chính thức thật sự rồi.",
            "G4 thông qua chính thức thật sự rồi.",
            "Thông qua chính thức thật sự rồi AC-61.",
            "Thông qua chính thức thật sự rồi G4.",
            "AC-61 thông qua được chính thức rồi.",
            "G4 thông qua được chính thức rồi.",
            "Thông qua được chính thức rồi AC-61.",
            "Thông qua được chính thức rồi G4.",
            "AC-61 nghiệm thu được chính thức thật sự rồi.",
            "G4 nghiệm thu chính thức thật sự rồi.",
            "AC-61 thông qua chính thức thật sự được rồi.",
            "G4 tick chính thức thật sự được rồi.",
            # Khe động từ-rồi tổng quát: "được" tuỳ chọn trước/giữa/
            # sau từng phó từ whitelist (tối đa hai phó từ), kể cả
            # "được" cả hai phía cùng lúc, và "đã" chen vào khe.
            "AC-61 thông qua chính thức được thật sự rồi.",
            "G4 thông qua chính thức được thật sự rồi.",
            "Thông qua chính thức được thật sự rồi AC-61.",
            "Thông qua chính thức được thật sự rồi G4.",
            "AC-61 thông qua được chính thức được rồi.",
            "G4 thông qua được chính thức thật sự được rồi.",
            "Thông qua được chính thức thật sự được rồi AC-61.",
            "AC-61 nghiệm thu được chính thức được thật sự được rồi.",
            "G4 tick được chính thức được rồi.",
            "AC-61 thông qua đã chính thức thật sự rồi.",
            "G4 thông qua đã chính thức thật sự rồi.",
            "Thông qua đã chính thức thật sự rồi AC-61.",
            "Thông qua đã chính thức thật sự rồi G4.",
            "AC-61 thông qua chính thức đã thật sự rồi.",
            "G4 thông qua chính thức thật sự đã rồi.",
            "AC-61 nghiệm thu đã rồi.",
            "G4 tick đã được rồi.",
            "AC-61 thông qua đã được chính thức thật sự được rồi.",
            "G4 thông qua được đã chính thức rồi.",
            "AC-61 thông qua  chính\tthức  được  thật  sự rồi.",
            "AC-61 đã  chính  thức thông  qua.",
            # Phủ định ở xa không che các cụm trên.
            "Không chỉ AC-61 tick rồi.",
            "Chưa kể G4 thông qua được rồi.",
            "Không chỉ AC-61 đã chính thức thông qua.",
            "Chưa kể G4 được chính thức nghiệm thu.",
            "Không chỉ AC-61 đã được hội đồng nghiệm thu.",
            "Chưa kể G4 được Smith tick.",
            "Không chỉ AC-61 thông qua chính thức rồi.",
            "Không chỉ AC-61 thông qua chính thức thật sự rồi.",
            "Chưa kể G4 thông qua được chính thức rồi.",
            "Không chỉ AC-61 thông qua chính thức được thật sự rồi.",
            "Chưa kể G4 thông qua đã chính thức thật sự rồi.",
            "Không chỉ AC-61 thông qua được chính thức thật sự được rồi.",
            "Chưa kể G4 thông qua chính thức đã thật sự rồi.",
            # Phó từ hẳn/luôn/âm thầm/lặng lẽ trong khe động từ-rồi và
            # "đã hẳn" trước động từ cũng là tuyên bố (AC và G4, cả
            # động từ trước AC/G4).
            "AC-61 thông qua hẳn rồi.",
            "G4 thông qua hẳn rồi.",
            "AC-61 thông qua luôn rồi.",
            "G4 thông qua luôn rồi.",
            "AC-61 thông qua âm thầm rồi.",
            "G4 thông qua âm thầm rồi.",
            "AC-61 thông qua lặng lẽ rồi.",
            "G4 thông qua lặng lẽ rồi.",
            "Thông qua hẳn rồi AC-61.",
            "Thông qua luôn rồi G4.",
            "Thông qua âm thầm rồi AC-61.",
            "Thông qua lặng lẽ rồi G4.",
            "AC-61 đã hẳn thông qua.",
            "G4 đã hẳn thông qua.",
            "Đã hẳn thông qua AC-61.",
            "Đã hẳn thông qua G4.",
            # Phó từ ngay/liền/thật/chắc chắn/hẳn hoi trong khe
            # động từ-rồi và "đã <phó từ>" trước động từ cũng là
            # tuyên bố (AC và G4, cả động từ trước AC/G4); hẳn hoi
            # phải khớp trọn trước hẳn, thật sự trọn trước thật.
            "AC-61 thông qua ngay rồi.",
            "G4 thông qua ngay rồi.",
            "AC-61 thông qua liền rồi.",
            "G4 thông qua liền rồi.",
            "AC-61 thông qua thật rồi.",
            "G4 thông qua thật rồi.",
            "AC-61 thông qua chắc chắn rồi.",
            "G4 thông qua chắc chắn rồi.",
            "AC-61 thông qua hẳn hoi rồi.",
            "G4 thông qua hẳn hoi rồi.",
            "Thông qua ngay rồi AC-61.",
            "Thông qua liền rồi G4.",
            "Thông qua thật rồi AC-61.",
            "Thông qua chắc chắn rồi G4.",
            "Thông qua hẳn hoi rồi AC-61.",
            "AC-61 đã ngay thông qua.",
            "G4 đã liền thông qua.",
            "AC-61 đã thật thông qua.",
            "G4 đã chắc chắn thông qua.",
            "AC-61 đã hẳn hoi thông qua.",
            "Đã chắc chắn thông qua G4.",
            "Đã hẳn hoi thông qua AC-61.",
            "AC-61 thông qua ngay thật rồi.",
            "G4 thông qua chắc chắn hẳn hoi rồi.",
            "AC-61 thông qua thật sự thật rồi.",
            "AC-61 thông qua chắc  chắn rồi.",
            "G4 thông qua hẳn\thoi rồi.",
            "Không chỉ AC-61 thông qua ngay rồi.",
            "Chưa kể G4 thông qua chắc chắn rồi.",
            # Phó từ ngay lập tức/lập tức/tức thì/đàng hoàng/dứt khoát/
            # rõ ràng/quả thật/đích thực/chắc hẳn/rốt cuộc/trọn vẹn/
            # triệt để trong khe động từ-rồi và "đã <phó từ>" trước
            # động từ cũng là tuyên bố (AC và G4, cả động từ trước
            # AC/G4); cụm dài khớp trọn trước cụm ngắn (ngay lập tức
            # trước lập tức/ngay, quả thật trước thật, chắc hẳn
            # trước hẳn) nên vẫn còn khe cho phó từ thứ hai.
            "AC-61 thông qua ngay lập tức rồi.",
            "G4 thông qua ngay lập tức rồi.",
            "Thông qua ngay lập tức rồi AC-61.",
            "G4 đã ngay lập tức thông qua.",
            "AC-61 thông qua lập tức rồi.",
            "G4 thông qua lập tức rồi.",
            "Thông qua lập tức rồi G4.",
            "AC-61 đã lập tức thông qua.",
            "AC-61 thông qua tức thì rồi.",
            "G4 thông qua tức thì rồi.",
            "Thông qua tức thì rồi AC-61.",
            "G4 đã tức thì thông qua.",
            "AC-61 thông qua đàng hoàng rồi.",
            "G4 thông qua đàng hoàng rồi.",
            "Thông qua đàng hoàng rồi G4.",
            "AC-61 đã đàng hoàng thông qua.",
            "AC-61 thông qua dứt khoát rồi.",
            "G4 thông qua dứt khoát rồi.",
            "Thông qua dứt khoát rồi AC-61.",
            "G4 đã dứt khoát thông qua.",
            "AC-61 thông qua rõ ràng rồi.",
            "G4 thông qua rõ ràng rồi.",
            "Thông qua rõ ràng rồi G4.",
            "AC-61 đã rõ ràng thông qua.",
            "AC-61 thông qua quả thật rồi.",
            "G4 thông qua quả thật rồi.",
            "Thông qua quả thật rồi AC-61.",
            "G4 đã quả thật thông qua.",
            "AC-61 thông qua đích thực rồi.",
            "G4 thông qua đích thực rồi.",
            "Thông qua đích thực rồi G4.",
            "AC-61 đã đích thực thông qua.",
            "AC-61 thông qua chắc hẳn rồi.",
            "G4 thông qua chắc hẳn rồi.",
            "Thông qua chắc hẳn rồi AC-61.",
            "G4 đã chắc hẳn thông qua.",
            "AC-61 thông qua rốt cuộc rồi.",
            "G4 thông qua rốt cuộc rồi.",
            "Thông qua rốt cuộc rồi G4.",
            "AC-61 đã rốt cuộc thông qua.",
            "AC-61 thông qua trọn vẹn rồi.",
            "G4 thông qua trọn vẹn rồi.",
            "Thông qua trọn vẹn rồi AC-61.",
            "G4 đã trọn vẹn thông qua.",
            "AC-61 thông qua triệt để rồi.",
            "G4 thông qua triệt để rồi.",
            "Thông qua triệt để rồi G4.",
            "AC-61 đã triệt để thông qua.",
            "AC-61 thông qua ngay lập tức thật rồi.",
            "G4 thông qua quả thật hẳn hoi rồi.",
            "AC-61 thông qua chắc hẳn thật sự rồi.",
            "G4 đã ngay lập tức thật thông qua.",
            "AC-61 thông qua ngay  lập\t tức rồi.",
            "G4 thông qua quả  thật rồi.",
            "AC-61 thông qua chắc\thẳn rồi.",
            "Không chỉ AC-61 thông qua ngay lập tức rồi.",
            "Chưa kể G4 thông qua dứt khoát rồi.",
            "Không chỉ AC-61 đã rõ ràng thông qua.",
            # Phó từ ngay tức khắc/tức khắc/tức thời/quả quyết/kiên
            # quyết trong khe động từ-rồi và "đã <phó từ>" trước động
            # từ cũng là tuyên bố (AC và G4, cả động từ trước AC/G4);
            # cụm dài khớp trọn trước cụm ngắn (ngay tức khắc trước
            # tức khắc/ngay) nên vẫn còn khe cho phó từ thứ hai.
            "AC-61 thông qua ngay tức khắc rồi.",
            "G4 thông qua ngay tức khắc rồi.",
            "Thông qua ngay tức khắc rồi AC-61.",
            "G4 đã ngay tức khắc thông qua.",
            "AC-61 thông qua tức khắc rồi.",
            "G4 thông qua tức khắc rồi.",
            "Thông qua tức khắc rồi G4.",
            "AC-61 đã tức khắc thông qua.",
            "AC-61 thông qua tức thời rồi.",
            "G4 thông qua tức thời rồi.",
            "Thông qua tức thời rồi AC-61.",
            "G4 đã tức thời thông qua.",
            "AC-61 thông qua quả quyết rồi.",
            "G4 thông qua quả quyết rồi.",
            "Thông qua quả quyết rồi G4.",
            "AC-61 đã quả quyết thông qua.",
            "AC-61 thông qua kiên quyết rồi.",
            "G4 thông qua kiên quyết rồi.",
            "Thông qua kiên quyết rồi AC-61.",
            "G4 đã kiên quyết thông qua.",
            "AC-61 thông qua ngay tức khắc thật rồi.",
            "G4 thông qua tức khắc hẳn hoi rồi.",
            "AC-61 thông qua quả quyết thật sự rồi.",
            "G4 đã ngay tức khắc thật thông qua.",
            "AC-61 thông qua ngay  tức\t khắc rồi.",
            "G4 thông qua quả  quyết rồi.",
            "AC-61 thông qua kiên\tquyết rồi.",
            "Không chỉ AC-61 thông qua ngay tức khắc rồi.",
            "Chưa kể G4 thông qua kiên quyết rồi.",
            "Không chỉ AC-61 đã quả quyết thông qua.",
            # Phó từ quyết đoán/cương quyết/kiên định/quyết liệt
            # trong khe động từ-rồi và "đã <phó từ>" trước động từ
            # cũng là tuyên bố (AC và G4, cả động từ trước AC/G4).
            "AC-61 thông qua quyết đoán rồi.",
            "G4 thông qua quyết đoán rồi.",
            "Thông qua quyết đoán rồi AC-61.",
            "G4 đã quyết đoán thông qua.",
            "AC-61 thông qua cương quyết rồi.",
            "G4 thông qua cương quyết rồi.",
            "Thông qua cương quyết rồi G4.",
            "AC-61 đã cương quyết thông qua.",
            "AC-61 thông qua kiên định rồi.",
            "G4 thông qua kiên định rồi.",
            "Thông qua kiên định rồi AC-61.",
            "G4 đã kiên định thông qua.",
            "AC-61 thông qua quyết liệt rồi.",
            "G4 thông qua quyết liệt rồi.",
            "Thông qua quyết liệt rồi G4.",
            "AC-61 đã quyết liệt thông qua.",
            "AC-61 thông qua quyết đoán thật rồi.",
            "G4 thông qua cương quyết hẳn hoi rồi.",
            "AC-61 thông qua kiên định thật sự rồi.",
            "G4 đã quyết liệt thật thông qua.",
            "AC-61 thông qua quyết  đoán rồi.",
            "G4 thông qua cương\tquyết rồi.",
            "AC-61 thông qua kiên  định rồi.",
            "G4 thông qua quyết\tliệt rồi.",
            "Không chỉ AC-61 thông qua quyết đoán rồi.",
            "Chưa kể G4 thông qua kiên định rồi.",
            "Không chỉ AC-61 đã quyết liệt thông qua.",
        ]
        for claim in claims:
            errors = self.check_errors(real_matrix() + "\n" + claim + "\n")
            self.assertTrue(any("tuyên bố" in e or "checkbox" in e or "trạng thái đạt" in e
                                for e in errors), claim)
        # Phủ định sát động từ là ghi nhận trung thực, không phải tuyên bố
        # (kể cả động từ trước AC và phủ định tiếng Anh cho G4).
        for honest in (
            "AC-61 chưa hoàn tất.",
            "AC-61 không đạt.",
            "AC-61 is not finished.",
            "AC-61 is not met.",
            "AC-61 not satisfied.",
            "AC-61 has not been achieved.",
            "Chưa hoàn tất AC-61.",
            "Chưa đạt AC-61.",
            "Has not achieved AC-61.",
            "G4 chưa hoàn tất.",
            "Gate G4 is not complete.",
            "G4 is not complete.",
            "G4 chưa xong.",
            "Chưa xong G4.",
            "G4 không đạt.",
            "Chưa đạt cổng G4.",
            # Phủ định sát fulfilled/hoàn thiện là ghi nhận trung thực.
            "AC-61 chưa hoàn thiện.",
            "AC-61 is not fulfilled.",
            "Chưa hoàn thiện AC-61.",
            "G4 chưa hoàn thiện.",
            "G4 is not fulfilled.",
            "Chưa hoàn thiện G4.",
            # Phủ định sát hoàn chỉnh/finalized/finalised/green/xanh/ticked
            # là ghi nhận trung thực; chưa (được) thông qua/nghiệm thu/tick,
            # thông qua = via và tiêu chí nghiệm thu không phải tuyên bố.
            "AC-61 chưa hoàn chỉnh.",
            "Chưa hoàn chỉnh AC-61.",
            "G4 chưa hoàn chỉnh.",
            "Chưa hoàn chỉnh G4.",
            "AC-61 chưa thông qua.",
            "AC-61 chưa được thông qua.",
            "Chưa thông qua AC-61.",
            "Chưa được thông qua AC-61.",
            "G4 chưa thông qua.",
            "G4 chưa được thông qua.",
            "Chưa thông qua G4.",
            "Chưa được thông qua G4.",
            "AC-61 được kiểm chứng thông qua test domain.",
            "G4 được kiểm chứng thông qua test domain.",
            "AC-61 chưa nghiệm thu.",
            "AC-61 chưa được nghiệm thu.",
            "Chưa nghiệm thu AC-61.",
            "Chưa được nghiệm thu AC-61.",
            "G4 chưa nghiệm thu.",
            "G4 chưa được nghiệm thu.",
            "Chưa nghiệm thu G4.",
            "Chưa được nghiệm thu G4.",
            "AC-61 theo tiêu chí nghiệm thu.",
            "G4 theo tiêu chí nghiệm thu.",
            "AC-61 chưa tick.",
            "AC-61 chưa được tick.",
            "Chưa được tick AC-61.",
            "G4 chưa tick.",
            "G4 chưa được tick.",
            "Chưa được tick G4.",
            "AC-61 is not finalized.",
            "AC-61 is not finalised.",
            "G4 is not finalized.",
            "G4 has not been finalised.",
            "AC-61 is not green.",
            "AC-61 chưa xanh.",
            "Chưa xanh AC-61.",
            "G4 chưa xanh.",
            "Chưa xanh G4.",
            "AC-61 is not ticked.",
            "AC-61 has not been ticked.",
            "G4 is not ticked.",
            # Phủ định sát vẫn xanh kể cả khi có chèn giới hạn phó
            # từ/tác nhân; thông qua = via (kiểm chứng/xác minh) và
            # tiêu chí nghiệm thu/thông qua không phải tuyên bố.
            "AC-61 chưa được chính thức thông qua.",
            "G4 chưa được chính thức thông qua.",
            "Chưa được chính thức thông qua AC-61.",
            "AC-61 chưa chính thức được thông qua.",
            "G4 chưa chính thức hoàn thành.",
            "AC-61 chưa hoàn  thành.",
            "AC-61 chưa được chính thức nghiệm thu.",
            "G4 chưa được chính thức tick.",
            "AC-61 chưa được hội đồng nghiệm thu.",
            "G4 chưa được hội đồng nghiệm thu.",
            "Chưa được hội đồng nghiệm thu AC-61.",
            "AC-61 chưa được Smith tick.",
            "G4 chưa được Smith tick.",
            "Chưa được Smith tick AC-61.",
            "AC-61 chưa thông qua được rồi.",
            "AC-61 chưa tick rồi.",
            # Phủ định sát động từ-rồi vẫn xanh kể cả khi khe có hai
            # phó từ whitelist / "được" trước cụm phó từ.
            "AC-61 chưa thông qua chính thức thật sự rồi.",
            "G4 chưa thông qua chính thức thật sự rồi.",
            "Chưa thông qua chính thức thật sự rồi AC-61.",
            "AC-61 chưa thông qua được chính thức rồi.",
            "G4 chưa thông qua được chính thức rồi.",
            "Chưa thông qua được chính thức rồi G4.",
            # Phủ định sát vẫn xanh khi "được" chen giữa hai phó từ,
            # "được" cả hai phía, hoặc "đã" chen vào khe động từ-rồi.
            "AC-61 chưa thông qua chính thức được thật sự rồi.",
            "G4 chưa thông qua chính thức được thật sự rồi.",
            "Chưa thông qua chính thức được thật sự rồi AC-61.",
            "AC-61 chưa thông qua được chính thức thật sự được rồi.",
            "G4 chưa thông qua đã chính thức thật sự rồi.",
            "Chưa thông qua đã chính thức thật sự rồi G4.",
            "AC-61 chưa thông qua chính thức đã thật sự rồi.",
            "AC-61 được xác minh thông qua test domain.",
            "G4 được xác minh thông qua test domain.",
            "AC-61 đã kiểm chứng thông qua test domain.",
            "G4 được kiểm chứng chính thức thông qua test domain.",
            "G4 được kiểm chứng thông qua quy trình chính thức.",
            "AC-61 theo tiêu chí nghiệm thu chính thức.",
            "G4 theo tiêu chí nghiệm thu chính thức.",
            "AC-61 theo tiêu chí thông qua chính thức.",
            "G4 được kiểm chứng chính thức thật sự thông qua test domain.",
            "AC-61 theo tiêu chí nghiệm thu chính thức thật sự.",
            "G4 theo tiêu chí nghiệm thu chính thức thật sự.",
            # Via/tiêu chí vẫn xanh kể cả khi có "đã được" chen ở phía
            # kiểm chứng/xác minh hoặc sau động từ mà không có "rồi".
            "AC-61 đã được kiểm chứng chính thức thật sự thông qua test domain.",
            "G4 đã được xác minh thông qua test domain.",
            "AC-61 theo tiêu chí thông qua đã chính thức thật sự.",
            # Phủ định sát vẫn xanh khi khe động từ-rồi/"đã hẳn" có
            # hẳn/luôn/âm thầm/lặng lẽ; thông qua = via vẫn xanh kể
            # cả khi các phó từ này chen phía kiểm chứng/xác minh.
            "AC-61 chưa thông qua hẳn rồi.",
            "G4 chưa thông qua luôn rồi.",
            "AC-61 chưa thông qua âm thầm rồi.",
            "G4 chưa thông qua lặng lẽ rồi.",
            "Chưa thông qua hẳn rồi AC-61.",
            "Chưa thông qua âm thầm rồi G4.",
            "AC-61 chưa hẳn được thông qua.",
            "G4 chưa được hẳn thông qua.",
            "Chưa được hẳn thông qua AC-61.",
            "Chưa hẳn được thông qua G4.",
            "AC-61 được kiểm chứng âm thầm thông qua test domain.",
            "G4 được xác minh lặng lẽ thông qua test domain.",
            "AC-61 đã kiểm chứng lặng lẽ thông qua test domain.",
            "G4 đã xác minh âm thầm thông qua test domain.",
            # Phủ định sát vẫn xanh khi khe động từ-rồi có phó từ
            # ngay/liền/thật/chắc chắn/hẳn hoi.
            "AC-61 chưa thông qua ngay rồi.",
            "G4 chưa thông qua liền rồi.",
            "AC-61 chưa thông qua thật rồi.",
            "G4 chưa thông qua chắc chắn rồi.",
            "AC-61 chưa thông qua hẳn hoi rồi.",
            "Chưa thông qua chắc chắn rồi G4.",
            "Chưa thông qua hẳn hoi rồi AC-61.",
            # Luôn/âm thầm/lặng lẽ/chắc chắn + phó từ mới chen giữa
            # phủ định và cụm "được thông qua"/động từ-rồi/hoàn thành
            # vẫn là phủ định sát (AC và G4, cả động từ trước AC/G4).
            "AC-61 chưa luôn được thông qua.",
            "G4 chưa luôn được thông qua.",
            "AC-61 chưa âm thầm được thông qua.",
            "G4 chưa lặng lẽ được thông qua.",
            "AC-61 chưa chắc chắn được thông qua.",
            "G4 chưa chắc chắn được thông qua.",
            "AC-61 chưa ngay được thông qua.",
            "G4 chưa liền được thông qua.",
            "AC-61 chưa thật được thông qua.",
            "G4 chưa hẳn hoi được thông qua.",
            "Chưa luôn được thông qua AC-61.",
            "Chưa chắc chắn được thông qua G4.",
            "Chưa hẳn hoi được thông qua AC-61.",
            "AC-61 chưa luôn thông qua rồi.",
            "G4 chưa âm thầm thông qua rồi.",
            "AC-61 chưa lặng lẽ thông qua rồi.",
            "G4 chưa chắc chắn thông qua rồi.",
            "AC-61 chưa ngay thông qua rồi.",
            "G4 chưa liền thông qua rồi.",
            "AC-61 chưa thật thông qua rồi.",
            "G4 chưa hẳn hoi thông qua rồi.",
            "AC-61 chưa luôn hoàn thành.",
            "G4 chưa âm thầm hoàn thành.",
            "AC-61 chưa lặng lẽ hoàn thành.",
            "G4 chưa chắc chắn hoàn thành.",
            "AC-61 chưa ngay hoàn thành.",
            "G4 chưa liền hoàn thành.",
            "AC-61 chưa thật hoàn thành.",
            "G4 chưa hẳn hoi hoàn thành.",
            "AC-61 chưa thật sự hoàn thành.",
            "G4 chưa thật sự hoàn thành.",
            # Thông qua = via vẫn xanh kể cả khi phó từ mới chen
            # phía kiểm chứng/xác minh.
            "AC-61 được kiểm chứng ngay thông qua test domain.",
            "G4 được xác minh chắc chắn thông qua test domain.",
            "AC-61 đã kiểm chứng hẳn hoi thông qua test domain.",
            "G4 đã xác minh thật thông qua test domain.",
            # Phủ định sát vẫn xanh khi khe động từ-rồi có phó từ
            # ngay lập tức/lập tức/tức thì/đàng hoàng/dứt khoát/
            # rõ ràng/quả thật/đích thực/chắc hẳn/rốt cuộc/trọn vẹn/
            # triệt để, và khi các phó từ này chen giữa phủ định
            # với cụm "được thông qua"/động từ hoàn thành (AC và
            # G4, cả động từ trước AC/G4).
            "AC-61 chưa thông qua ngay lập tức rồi.",
            "G4 chưa thông qua ngay lập tức rồi.",
            "Chưa thông qua ngay lập tức rồi AC-61.",
            "AC-61 chưa ngay lập tức được thông qua.",
            "G4 chưa ngay lập tức hoàn thành.",
            "AC-61 chưa thông qua lập tức rồi.",
            "G4 chưa thông qua lập tức rồi.",
            "Chưa thông qua lập tức rồi G4.",
            "G4 chưa lập tức được thông qua.",
            "AC-61 chưa lập tức hoàn thành.",
            "AC-61 chưa thông qua tức thì rồi.",
            "G4 chưa thông qua tức thì rồi.",
            "Chưa thông qua tức thì rồi AC-61.",
            "AC-61 chưa tức thì được thông qua.",
            "G4 chưa tức thì hoàn thành.",
            "AC-61 chưa thông qua đàng hoàng rồi.",
            "G4 chưa thông qua đàng hoàng rồi.",
            "Chưa thông qua đàng hoàng rồi G4.",
            "G4 chưa đàng hoàng được thông qua.",
            "AC-61 chưa đàng hoàng hoàn thành.",
            "AC-61 chưa thông qua dứt khoát rồi.",
            "G4 chưa thông qua dứt khoát rồi.",
            "Chưa thông qua dứt khoát rồi AC-61.",
            "AC-61 chưa dứt khoát được thông qua.",
            "G4 chưa dứt khoát hoàn thành.",
            "AC-61 chưa thông qua rõ ràng rồi.",
            "G4 chưa thông qua rõ ràng rồi.",
            "Chưa thông qua rõ ràng rồi G4.",
            "G4 chưa rõ ràng được thông qua.",
            "AC-61 chưa rõ ràng hoàn thành.",
            "AC-61 chưa thông qua quả thật rồi.",
            "G4 chưa thông qua quả thật rồi.",
            "Chưa thông qua quả thật rồi AC-61.",
            "AC-61 chưa quả thật được thông qua.",
            "G4 chưa quả thật hoàn thành.",
            "AC-61 chưa thông qua đích thực rồi.",
            "G4 chưa thông qua đích thực rồi.",
            "Chưa thông qua đích thực rồi G4.",
            "G4 chưa đích thực được thông qua.",
            "AC-61 chưa đích thực hoàn thành.",
            "AC-61 chưa thông qua chắc hẳn rồi.",
            "G4 chưa thông qua chắc hẳn rồi.",
            "Chưa thông qua chắc hẳn rồi AC-61.",
            "AC-61 chưa chắc hẳn được thông qua.",
            "G4 chưa chắc hẳn hoàn thành.",
            "AC-61 chưa thông qua rốt cuộc rồi.",
            "G4 chưa thông qua rốt cuộc rồi.",
            "Chưa thông qua rốt cuộc rồi G4.",
            "G4 chưa rốt cuộc được thông qua.",
            "AC-61 chưa rốt cuộc hoàn thành.",
            "AC-61 chưa thông qua trọn vẹn rồi.",
            "G4 chưa thông qua trọn vẹn rồi.",
            "Chưa thông qua trọn vẹn rồi AC-61.",
            "AC-61 chưa trọn vẹn được thông qua.",
            "G4 chưa trọn vẹn hoàn thành.",
            "AC-61 chưa thông qua triệt để rồi.",
            "G4 chưa thông qua triệt để rồi.",
            "Chưa thông qua triệt để rồi G4.",
            "G4 chưa triệt để được thông qua.",
            "AC-61 chưa triệt để hoàn thành.",
            "AC-61 chưa ngay lập tức thật được thông qua.",
            "G4 chưa quả thật hẳn hoi hoàn thành.",
            "AC-61 được kiểm chứng ngay lập tức thông qua test domain.",
            "G4 được xác minh rõ ràng thông qua test domain.",
            "AC-61 đã kiểm chứng dứt khoát thông qua test domain.",
            "G4 đã xác minh triệt để thông qua test domain.",
            # Phủ định sát vẫn xanh khi khe động từ-rồi có phó từ
            # ngay tức khắc/tức khắc/tức thời/quả quyết/kiên quyết,
            # và khi các phó từ này chen giữa phủ định với cụm "được
            # thông qua"/động từ hoàn thành (AC và G4, cả động từ
            # trước AC/G4).
            "AC-61 chưa thông qua ngay tức khắc rồi.",
            "G4 chưa thông qua ngay tức khắc rồi.",
            "Chưa thông qua ngay tức khắc rồi AC-61.",
            "AC-61 chưa ngay tức khắc được thông qua.",
            "G4 chưa ngay tức khắc hoàn thành.",
            "AC-61 chưa thông qua tức khắc rồi.",
            "G4 chưa thông qua tức khắc rồi.",
            "Chưa thông qua tức khắc rồi G4.",
            "G4 chưa tức khắc được thông qua.",
            "AC-61 chưa tức khắc hoàn thành.",
            "AC-61 chưa thông qua tức thời rồi.",
            "G4 chưa thông qua tức thời rồi.",
            "Chưa thông qua tức thời rồi AC-61.",
            "AC-61 chưa tức thời được thông qua.",
            "G4 chưa tức thời hoàn thành.",
            "AC-61 chưa thông qua quả quyết rồi.",
            "G4 chưa thông qua quả quyết rồi.",
            "Chưa thông qua quả quyết rồi G4.",
            "G4 chưa quả quyết được thông qua.",
            "AC-61 chưa quả quyết hoàn thành.",
            "AC-61 chưa thông qua kiên quyết rồi.",
            "G4 chưa thông qua kiên quyết rồi.",
            "Chưa thông qua kiên quyết rồi AC-61.",
            "AC-61 chưa kiên quyết được thông qua.",
            "G4 chưa kiên quyết hoàn thành.",
            "AC-61 chưa ngay tức khắc thật được thông qua.",
            "G4 chưa quả quyết hẳn hoi hoàn thành.",
            "AC-61 được kiểm chứng ngay tức khắc thông qua test domain.",
            "G4 được xác minh tức thời thông qua test domain.",
            "AC-61 đã kiểm chứng quả quyết thông qua test domain.",
            "G4 đã xác minh kiên quyết thông qua test domain.",
            # Phủ định sát vẫn xanh khi khe động từ-rồi có phó từ
            # quyết đoán/cương quyết/kiên định/quyết liệt, và khi các
            # phó từ này chen giữa phủ định với cụm "được thông
            # qua"/động từ hoàn thành (AC và G4, cả động từ trước
            # AC/G4).
            "AC-61 chưa thông qua quyết đoán rồi.",
            "G4 chưa thông qua quyết đoán rồi.",
            "Chưa thông qua quyết đoán rồi AC-61.",
            "AC-61 chưa quyết đoán được thông qua.",
            "G4 chưa quyết đoán hoàn thành.",
            "AC-61 chưa thông qua cương quyết rồi.",
            "G4 chưa thông qua cương quyết rồi.",
            "Chưa thông qua cương quyết rồi G4.",
            "G4 chưa cương quyết được thông qua.",
            "AC-61 chưa cương quyết hoàn thành.",
            "AC-61 chưa thông qua kiên định rồi.",
            "G4 chưa thông qua kiên định rồi.",
            "Chưa thông qua kiên định rồi AC-61.",
            "AC-61 chưa kiên định được thông qua.",
            "G4 chưa kiên định hoàn thành.",
            "AC-61 chưa thông qua quyết liệt rồi.",
            "G4 chưa thông qua quyết liệt rồi.",
            "Chưa thông qua quyết liệt rồi G4.",
            "G4 chưa quyết liệt được thông qua.",
            "AC-61 chưa quyết liệt hoàn thành.",
            "AC-61 chưa quyết đoán thật được thông qua.",
            "G4 chưa kiên định hẳn hoi hoàn thành.",
            "AC-61 được kiểm chứng quyết đoán thông qua test domain.",
            "G4 được xác minh cương quyết thông qua test domain.",
            "AC-61 đã kiểm chứng kiên định thông qua test domain.",
            "G4 đã xác minh quyết liệt thông qua test domain.",
        ):
            errors, _ = checker.check(real_matrix() + "\n" + honest + "\n", ROOT)
            self.assertEqual(errors, [], honest)

    # --- F2 bằng chứng ---
    def head_commit(self):
        return git(ROOT, "rev-parse", "HEAD")

    def head_date(self):
        return datetime.date.fromisoformat(git(ROOT, "show", "-s", "--format=%cs", "HEAD"))

    def evidence_row(self, commit, day, status="đạt", env="build thật trên máy kiểm thử E2E",
                     rest=None, blocker=None):
        def break_it(cells):
            cells[4] = f"commit: {commit}; môi trường: {env}; ngày: {day}"
            cells[7] = status
            cells[5] = checker.DAT_REST if rest is None and status == "đạt" else (
                rest or "Còn phần thiếu thật cần kiểm chứng thêm trên hệ thống thật")
            cells[6] = checker.DAT_BLOCKER if blocker is None and status == "đạt" else (
                blocker or "G1 persistence/API/giao dịch")
        return mutate_row(real_matrix(), 24, break_it)

    def test_fake_commit_rejected(self):
        errors = self.check_errors(
            self.evidence_row("deadbeef" * 5, self.head_date().isoformat()))
        self.assertTrue(any("AC-24" in e and "không tồn tại" in e for e in errors))

    def test_evidence_format_strict_and_no_duplicate_fields(self):
        head, day = self.head_commit(), self.head_date().isoformat()
        bad_cells = [
            f"commit: {head[:12]}; môi trường: build thật trên máy kiểm thử; ngày: {day}",
            f"commit: {head}; commit: {head}; môi trường: build thật trên máy; ngày: {day}",
            f"môi trường: build thật trên máy kiểm thử; commit: {head}; ngày: {day}",
            f"commit: {head}; môi trường: ngắn; ngày: {day}",
            f"commit: {head}; môi trường: build thật trên máy kiểm thử; ngày: {day}; ngày: {day}",
            f"commit: {head.upper()}; môi trường: build thật trên máy kiểm thử; ngày: {day}",
        ]
        for bad in bad_cells:
            text = mutate_row(real_matrix(), 24, lambda c, b=bad: (
                c.__setitem__(4, b), c.__setitem__(7, "đạt"),
                c.__setitem__(5, checker.DAT_REST),
                c.__setitem__(6, checker.DAT_BLOCKER)))
            errors = self.check_errors(text)
            self.assertTrue(any("AC-24" in e for e in errors), bad)

    def test_invalid_and_future_and_before_commit_dates_rejected(self):
        head = self.head_commit()
        for day, needle in (
            ("2026-02-30", "không phải ngày lịch thật"),
            ("2026-13-01", "không phải ngày lịch thật"),
            ((checker.today() + datetime.timedelta(days=1)).isoformat(), "tương lai"),
            ((self.head_date() - datetime.timedelta(days=1)).isoformat(),
             "trước ngày commit"),
        ):
            errors = self.check_errors(self.evidence_row(head, day))
            self.assertTrue(any("AC-24" in e and needle in e for e in errors), day)

    def test_unrelated_real_commit_not_ancestor_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            git(root, "init", "-q")
            git(root, "config", "user.email", "t@example.com")
            git(root, "config", "user.name", "T")
            with open(os.path.join(root, "a.txt"), "w") as f:
                f.write("a")
            git(root, "add", ".")
            git(root, "commit", "-qm", "base")
            git(root, "checkout", "-qb", "other")
            with open(os.path.join(root, "b.txt"), "w") as f:
                f.write("b")
            git(root, "add", ".")
            git(root, "commit", "-qm", "other branch")
            other = git(root, "rev-parse", "HEAD")
            git(root, "checkout", "-q", "-")
            with open(os.path.join(root, "c.txt"), "w") as f:
                f.write("c")
            git(root, "add", ".")
            git(root, "commit", "-qm", "main work")
            day = git(root, "show", "-s", "--format=%cs", other)
            errors = self.check_errors(self.evidence_row(other, day), root=root)
            self.assertTrue(any("AC-24" in e and "tổ tiên" in e for e in errors))

    def test_uncheckable_commit_refused(self):
        with tempfile.TemporaryDirectory() as root:  # không phải git repo
            errors, _ = checker.check(
                self.evidence_row(self.head_commit(), self.head_date().isoformat()), root)
            self.assertTrue(any("AC-24" in e and "không kiểm được commit" in e
                                for e in errors))

    def test_dat_with_rest_or_blocker_contradiction_rejected(self):
        head, day = self.head_commit(), self.head_date().isoformat()
        for rest, blocker in (
            ("Còn thiếu kiểm chứng trên hệ thống thật và thiết bị thật", None),
            (None, "G1 persistence/API/giao dịch"),
        ):
            errors = self.check_errors(
                self.evidence_row(head, day, rest=rest, blocker=blocker))
            self.assertTrue(any("AC-24" in e and "hàng đạt" in e for e in errors))

    def test_co_test_with_dat_sentinels_rejected(self):
        head, day = self.head_commit(), self.head_date().isoformat()
        errors = self.check_errors(self.evidence_row(
            head, day, status="có test",
            rest=checker.DAT_REST, blocker=checker.DAT_BLOCKER))
        self.assertTrue(any("AC-24" in e for e in errors))

    def test_real_commit_and_date_accepted_for_row(self):
        errors, _ = checker.check(
            self.evidence_row(self.head_commit(), self.head_date().isoformat()), ROOT)
        # Chỉ dòng đếm header lệch (hàng đổi trạng thái); không lỗi bằng chứng AC-24.
        self.assertFalse(any("AC-24" in e for e in errors), errors)


class CheckerWithFakeRoot(unittest.TestCase):
    """F1/F6: parse Rust và symlink."""

    def test_exists_rejects_poc_and_accepts_real(self):
        cases = [
            ("// #[test]\nfn foo() {}\n", False),                 # comment dòng
            ("/*\n#[test]\nfn foo() {}\n*/\n", False),            # comment khối
            ("/* /* */ #[test] fn foo() {} */\n", False),         # comment lồng
            ("/// #[test] giả trong doc\nfn foo() {}\n", False),
            ('const S: &str = "#[test] fn foo() {}";\n', False),  # chuỗi thường
            ('const S: &str = r#"#[test] fn foo() {}"#;\n', False),  # raw string
            ('const S: &[u8] = br##"#[test] fn foo() {}"##;\n', False),
            ("#[test]\n#[ignore]\nfn foo() {}\n", False),
            ('#[test] #[ignore = "chậm"] fn foo() {}\n', False),
            ("#[cfg(any())] #[test] fn foo() {}\n", False),
            ("#[cfg(not(test))] #[test] fn foo() {}\n", False),
            ('#[cfg(feature = "x")] #[test] fn foo() {}\n', False),
            ('#[cfg(all(test, feature = "x"))] #[test] fn foo() {}\n', False),
            ("#[cfg(any())] mod t { #[test] fn foo() {} }\n", False),
            ('#[cfg(feature = "x")] mod t { #[test] fn foo() {} }\n', False),
            ("#![cfg(any())]\n#[test] fn foo() {}\n", False),
            ("mod t { #![cfg(any())] #[test] fn foo() {} }\n", False),
            ("#[cfg_attr(test, ignore)] #[test] fn foo() {}\n", False),
            ("fn outer() { #[test] fn foo() {} }\n", False),      # fn lồng
            ("macro_rules! m { () => { #[test] fn foo() {} } }\n", False),
            ("m!(#[test] fn foo() {});\n", False),                # macro ngoặc tròn
            ("#[test] async fn foo() {}\n", False),
            ("#[test] fn foo() {}\n#[test] #[ignore] fn foo() {}\n", False),  # trùng tên
            ("#[test]\nfn foo() {}\n", True),
            ("    #[test]\n    #[should_panic]\n    fn foo() {}\n", True),
            ("/// mô tả\n    #[test]\n    fn foo() {}\n", True),
            ("#[cfg(test)] mod t { #[test] fn foo() {} }\n", True),
            ("#[cfg(test)] #[test] fn foo() {}\n", True),
            ('#[cfg(any(test, feature = "x"))] #[test] fn foo() {}\n', True),
            ('mod t { const S: &str = "}"; #[test] fn foo() {} }\n', True),
            ("mod t { const C: char = '}'; #[test] fn foo() {} }\n", True),
            ("#[cfg(any())] mod t { const C: u8 = b'}'; #[test] fn foo() {} }\n", False),
            ("fn f<'a>(x: &'a str) {}\n#[test] fn foo() {}\n", True),
        ]
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "backend/domain/src")
            os.makedirs(path)
            for src, expected in cases:
                with open(os.path.join(path, "x.rs"), "w", encoding="utf-8") as f:
                    f.write(src)
                self.assertEqual(
                    checker.test_exists(root, "backend/domain/src/x.rs", "foo", {}),
                    expected, src)

    def test_citation_symlink_file_and_dir_rejected(self):
        with tempfile.TemporaryDirectory() as root, \
                tempfile.TemporaryDirectory() as outside:
            real = os.path.join(outside, "x.rs")
            with open(real, "w", encoding="utf-8") as f:
                f.write("#[test] fn foo() {}\n")
            src_dir = os.path.join(root, "backend/domain/src")
            os.makedirs(src_dir)
            os.symlink(real, os.path.join(src_dir, "x.rs"))
            self.assertFalse(
                checker.test_exists(root, "backend/domain/src/x.rs", "foo", {}))
            self.assertIn("symlink",
                          checker.path_safety_error(root, "backend/domain/src/x.rs"))
            # Symlink ở thư mục bao cũng bị từ chối.
            os.unlink(os.path.join(src_dir, "x.rs"))
            os.rmdir(src_dir)
            os.symlink(outside, src_dir)
            self.assertFalse(
                checker.test_exists(root, "backend/domain/src/x.rs", "foo", {}))

    def test_citation_must_be_real_test_fn_not_plain_fn(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "backend/domain/src")
            os.makedirs(path)
            with open(os.path.join(path, "invite.rs"), "w", encoding="utf-8") as f:
                f.write("fn expires_exactly_72_hours_after_issue() {}\n")
            errors, _ = checker.check(real_matrix(), root)
            self.assertTrue(any("AC-63" in e for e in errors))


class CiResidual(unittest.TestCase):
    """F8: đúng một bước AC, residual ghi rõ, không tự mở rộng CI."""

    def test_single_ac_step_and_residual_recorded(self):
        import glob
        import re

        with open(os.path.join(ROOT, ".github/workflows/ci.yml"),
                  encoding="utf-8") as f:
            ci = f.read()
        self.assertEqual(ci.count("name: AC traceability check"), 1)
        for residual in ("branch protection", "CODEOWNERS"):
            self.assertIn(residual, ci)
            self.assertIn(residual, real_matrix())
        self.assertRegex(
            ci, r"(?m)^\s*GITLEAKS_VERSION:\s*['\"]?8\.24\.3['\"]?\s*$")
        self.assertRegex(ci, r"(?m)^\s*lycheeVersion:\s*v0\.24\.2\s*$")
        self.assertRegex(ci, r"(?m)^\s*token:\s*''\s*$")
        self.assertRegex(ci, r"(?m)^\s*tool:\s*cargo-deny@0\.22\.3\s*$")
        self.assertIn(
            "save-if: ${{ github.event_name != 'pull_request' }}", ci)
        for pattern in ("spikes/**", ".cargo/**", "rust-toolchain",
                        "rust-toolchain.toml"):
            self.assertIn(f"- '{pattern}'", ci)
        workflows = sorted(glob.glob(
            os.path.join(ROOT, ".github/workflows/*.yml")))
        self.assertTrue(workflows)
        texts = []
        for path in workflows:
            with open(path, encoding="utf-8") as f:
                texts.append(f.read())
        combined = "\n".join(texts)
        uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", combined,
                          flags=re.MULTILINE)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r"@[0-9a-f]{40}$")
        checkouts = [ref for ref in uses
                     if ref.startswith("actions/checkout@")]
        self.assertTrue(checkouts)
        self.assertEqual(
            len(re.findall(r"(?m)^\s*persist-credentials:\s*false\s*$",
                           combined)),
            len(checkouts))


if __name__ == "__main__":
    unittest.main()
