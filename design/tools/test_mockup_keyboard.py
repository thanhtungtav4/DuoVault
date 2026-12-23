# -*- coding: utf-8 -*-
"""Test tĩnh cho hotspot bàn phím của mockup DuetVault.

Chạy builder ra thư mục tạm (argv OUT) rồi parse HTML bằng html.parser.

Giới hạn của test tĩnh (không có trình duyệt):
- Không kiểm chứng được thứ tự Tab thật, khả năng nhìn thấy vòng focus,
  layout sau khi div/span thành button, hay tương phản màu.
- Tên accessible tính gần đúng: aria-label nếu có, không thì textContent
  đã gộp khoảng trắng. Không mô phỏng aria-labelledby, nội dung sinh bởi
  CSS, hay phần tử ẩn/hiện theo CSS/JS.
- JS quản lý focus không được thực thi; chỉ khẳng định nguyên văn chuỗi mã
  nguồn focusFirst/show (ưu tiên data-focus-first, ẩn view không active)
  và điểm focus mặc định suy ra tĩnh từ DOM (dấu data-focus-first, không
  thì hotspot đầu tiên). Hành vi Enter/Tab thật cần trình duyệt.
"""
import collections
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser

HERE = pathlib.Path(__file__).resolve().parent
BUILDER = HERE / "build_mockup.py"

# Đích data-go theo thứ tự DOM từng màn, chốt trước khi chuyển sang button:
# khẳng định chuyển đổi giữ nguyên 1:1 (183 hotspot, cùng đích, cùng thứ tự).
EXPECTED_GO = {
    1: [2, 35], 2: [1, 3], 3: [2, 4, 4, 4], 4: [3, 5], 5: [4, 6, 6],
    6: [5, 7, 7], 7: [6, 9, 9], 8: [9, 9],
    9: [8, 39, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 10, 14, 37],
    10: [9, 11], 11: [9, 12], 12: [9, 9], 13: [9, 21],
    14: [15, 40, 44, 20, 27, 29, 42, 9, 37], 15: [14, 16], 16: [15, 17],
    17: [16, 18], 18: [17, 14, 19, 25], 19: [18, 20, 14],
    20: [14, 23, 41, 42, 24, 22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 22, 21],
    21: [20, 20], 22: [31, 20, 23], 23: [20, 24, 43, 45, 42], 24: [23],
    25: [1, 26, 14], 26: [25, 14], 27: [14, 28], 28: [14, 14],
    29: [14, 33, 30], 30: [20, 14], 31: [14, 32], 32: [14, 23, 23],
    33: [29, 14], 34: [14, 20, 14], 35: [1, 38, 36, 5], 36: [35, 9],
    37: [44, 38, 53, 54, 52, 49, 47, 51, 9, 14], 38: [37], 39: [9, 10],
    40: [14, 15, 15, 25], 41: [20, 20, 14], 42: [14], 43: [20, 34, 20],
    44: [14, 14], 45: [23], 46: [51, 20], 47: [37, 46, 48, 37],
    48: [47, 1, 37], 49: [37, 50], 50: [37, 37], 51: [37, 46, 50, 53, 37],
    52: [14, 14, 14, 51], 53: [37, 35], 54: [37, 37],
}
TOTAL_GO = 183
DEMO_BUTTONS = 11  # button demo không data-go trong khung, giữ nguyên focusable
ARIA_LABEL_BUTTONS = 78  # 49 nút icon + 27 tile + 1 media + 1 OTP

# Tên điểm focus mặc định từng màn khi vào bằng bàn phím (data-focus-first
# nếu có, không thì hotspot đầu tiên). Chốt cả 54 màn: màn phá hoại/cấp
# quyền/xác thực không được focus mặc định vào hành động đó (Enter
# auto-repeat/quán tính kích hoạt nhầm) — 8 mật khẩu thay Face ID, 12 Giữ
# lại thay Xóa bản gốc, 22 Quay lại thay media giả lập chụp, 28 Từ chối
# thay Cho xem, 30 tiêu đề (không có nút an toàn: Gia hạn/Xóa space).
EXPECTED_FOCUS_FIRST = {
    1: "Bắt đầu", 2: "Quay lại", 3: "Quay lại", 4: "Quay lại",
    5: "Quay lại", 6: "Quay lại", 7: "Quay lại",
    8: "Dùng mật khẩu két", 9: "Khóa két, tới màn Mở két", 10: "Đóng",
    11: "Đóng", 12: "Giữ lại", 13: "Quay lại màn Két",
    14: "Tạo space mới, tới màn Chọn cloud", 15: "Quay lại",
    16: "Quay lại", 17: "Quay lại", 18: "Đóng", 19: "Đóng",
    20: "Quay lại", 21: "Đóng", 22: "Quay lại màn Nội dung space",
    23: "Quay lại", 24: "Quay lại", 25: "Đóng", 26: "Quay lại",
    27: "Quay lại", 28: "Từ chối", 29: "Quay lại",
    30: "Gia hạn cho Minh?", 31: "Đã hiểu", 32: "Quay lại", 33: "Đóng",
    34: "Quay lại", 35: "Quay lại", 36: "Quay lại", 37: "Nâng cấp",
    38: "Quay lại", 39: "Quay lại", 40: "Quay lại", 41: "Quay lại",
    42: "Đã hiểu", 43: "Đóng", 44: "Quay lại", 45: "Quay lại",
    46: "Quay lại", 47: "Quay lại", 48: "Quay lại", 49: "Quay lại",
    50: "Quay lại", 51: "Quay lại", 52: "Quay lại", 53: "Quay lại",
    54: "Quay lại",
}
# Màn phải đánh dấu data-focus-first tường minh (hotspot đầu không an toàn).
FOCUS_FIRST_SCREENS = {8, 12, 22, 28, 30}
# Lớp hai sau bảng chốt trên: nút focus mặc định không bao giờ mang tên
# hành động phá hoại/cấp quyền/xác thực, kể cả khi bảng chốt bị sửa ẩu.
# (Tiêu đề màn 30 không phải nút nên không áp denylist này.)
FOCUS_FIRST_DENY = re.compile(
    r"xóa|thu hồi|cho xem|cấp quyền|đóng tài khoản|gia hạn|hủy lời mời|"
    r"rời space|chuyển chủ|mở bằng face id|giả lập chụp|để hệ thống xóa|"
    r"mở lại|thêm .* vào space|tôi đã lưu|bật face id|tham gia|"
    r"chia sẻ lời mời|khóa tài khoản|đăng ký passkey",
    re.IGNORECASE)

VOID = {"meta", "link", "br", "hr", "img", "input", "use", "path", "rect",
        "circle", "line", "polyline", "polygon"}


class Node:
    def __init__(self, tag, attrs, parent):
        self.tag = tag
        self.attrs = dict(attrs)
        self.parent = parent
        self.children = []
        self.text = []

    @property
    def classes(self):
        return set(self.attrs.get("class", "").split())

    def ancestors(self):
        node = self.parent
        while node is not None:
            yield node
            node = node.parent

    def text_content(self):
        parts = list(self.text)
        for child in self.children:
            parts.append(child.text_content())
        return " ".join(" ".join(parts).split())

    def accessible_name(self):
        label = self.attrs.get("aria-label", "").strip()
        return label if label else self.text_content()


class TreeParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("#root", [], None)
        self.stack = [self.root]
        self.nodes = []

    def _add(self, tag, attrs):
        node = Node(tag, attrs, self.stack[-1])
        self.stack[-1].children.append(node)
        self.nodes.append(node)
        return node

    def handle_starttag(self, tag, attrs):
        node = self._add(tag, attrs)
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self._add(tag, attrs)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        self.stack[-1].text.append(data)


def parse(html):
    parser = TreeParser()
    parser.feed(html)
    parser.close()
    return parser.nodes


def in_phone(node):
    return any("phone" in a.classes for a in node.ancestors())


def descendants(node):
    for child in node.children:
        yield child
        yield from descendants(child)


def view_number(node):
    for a in node.ancestors():
        if "view" in a.classes and a.attrs.get("id", "").startswith("v"):
            return int(a.attrs["id"][1:])
    return None


class MockupKeyboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        result = subprocess.run(
            [sys.executable, str(BUILDER), cls.tmp.name],
            capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        out = pathlib.Path(cls.tmp.name)
        cls.prototype = (out / "prototype.html").read_text(encoding="utf-8")
        cls.gallery = (out / "mockup-app.html").read_text(encoding="utf-8")
        cls.proto_nodes = parse(cls.prototype)
        cls.gallery_nodes = parse(cls.gallery)
        cls.phone_buttons = [n for n in cls.proto_nodes
                             if n.tag == "button" and in_phone(n)]
        cls.hotspots = [n for n in cls.proto_nodes if "data-go" in n.attrs]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_committed_html_matches_builder_output(self):
        # HTML đã commit phải là output hiện tại của builder; sửa builder
        # mà quên sinh lại (hoặc sửa tay HTML) sẽ đỏ ở đây.
        committed = HERE.parent / "mockup"
        for name, built in (("prototype.html", self.prototype),
                            ("mockup-app.html", self.gallery)):
            self.assertTrue(
                (committed / name).read_text(encoding="utf-8") == built,
                f"{name} đã commit lệch output builder — sinh lại mockup")

    def test_54_views_each_with_hotspot_and_same_destinations(self):
        views = [n for n in self.proto_nodes if "view" in n.classes]
        self.assertEqual([int(v.attrs["id"][1:]) for v in views],
                         list(range(1, 55)))
        self.assertEqual(len(self.hotspots), TOTAL_GO)
        by_view = collections.defaultdict(list)
        for node in self.hotspots:
            self.assertTrue(in_phone(node), "hotspot ngoài khung điện thoại")
            by_view[view_number(node)].append(int(node.attrs["data-go"]))
        for number in range(1, 55):
            self.assertGreaterEqual(len(by_view[number]), 1,
                                    f"màn {number} không có hotspot")
            self.assertEqual(by_view[number], EXPECTED_GO[number],
                             f"đích data-go màn {number} đổi khác trước")

    def test_all_phone_buttons_are_real_buttons(self):
        self.assertEqual(len(self.phone_buttons), TOTAL_GO + DEMO_BUTTONS)
        for node in self.phone_buttons:
            self.assertEqual(node.attrs.get("type"), "button")
            self.assertNotIn("disabled", node.attrs)
            self.assertNotIn("tabindex", node.attrs)
        for node in self.hotspots:
            self.assertEqual(node.tag, "button",
                             f"hotspot còn là <{node.tag}>")
        # Không tabindex dương/0 trong khung, không role=button + keydown tự
        # chế. Ngoại lệ duy nhất: tiêu đề data-focus-first tabindex="-1"
        # (màn 30, focus chương trình được nhưng không vào thứ tự Tab).
        for node in self.proto_nodes:
            if in_phone(node):
                if "tabindex" in node.attrs:
                    self.assertEqual(node.attrs["tabindex"], "-1")
                    self.assertIn("data-focus-first", node.attrs)
                    self.assertNotEqual(node.tag, "button")
                self.assertNotEqual(node.attrs.get("role"), "button")

    def test_accessible_names_nonempty_and_unique_per_screen(self):
        by_view = collections.defaultdict(list)
        for node in self.phone_buttons:
            name = node.accessible_name()
            self.assertTrue(name, f"màn {view_number(node)}: tên rỗng "
                                  f"({node.attrs.get('class')})")
            by_view[view_number(node)].append(name)
        for number, names in by_view.items():
            dupes = [n for n, c in collections.Counter(names).items() if c > 1]
            self.assertEqual(dupes, [], f"màn {number} trùng tên: {dupes}")

    def test_aria_label_only_for_icon_tile_media_otp(self):
        labelled = [n for n in self.phone_buttons if "aria-label" in n.attrs]
        self.assertEqual(len(labelled), ARIA_LABEL_BUTTONS)
        for node in labelled:
            self.assertTrue(
                node.classes & {"iconbtn", "tile", "media", "otp"},
                f"aria-label trên nút có chữ: {node.attrs.get('class')} "
                f"{node.accessible_name()!r}")
        tiles = [n for n in labelled if "tile" in n.classes]
        self.assertEqual(len(tiles), 27)
        for tile in tiles:
            self.assertRegex(tile.accessible_name(),
                             r"^Mở (ảnh|video) \d+(, dài \d+:\d+)?$")

    def test_no_nested_button_or_hotspot(self):
        for node in self.phone_buttons + self.hotspots:
            for ancestor in node.ancestors():
                self.assertNotEqual(ancestor.tag, "button",
                                    "button lồng button")
                self.assertNotIn("data-go", ancestor.attrs,
                                 "hotspot lồng hotspot")

    def test_decorative_elements_not_focusable(self):
        # Trang trí không data-go (opt radio, seg, pills, toggle, field,
        # icon more/lock, pause, chip trạng thái, tab active) không thành
        # button và không có tabindex. Tổng button đã chốt ở test trên.
        decorative = {"opt", "seg", "pills", "toggle", "field", "pbtn",
                      "radio", "chip", "tab", "iconbtn", "tile", "media"}
        for node in self.proto_nodes:
            if not in_phone(node) or "data-go" in node.attrs:
                continue
            if node.classes & decorative:
                self.assertNotEqual(node.tag, "button",
                                    f"trang trí thành button: {node.classes}")
                self.assertNotIn("tabindex", node.attrs)

    def test_icons_hidden_from_accessible_name(self):
        icons = [n for n in self.proto_nodes
                 if n.tag == "svg" and "ic" in n.classes]
        self.assertTrue(icons)
        for icon in icons:
            self.assertEqual(icon.attrs.get("aria-hidden"), "true")
            self.assertEqual(icon.attrs.get("focusable"), "false")

    def test_gallery_all_buttons_disabled(self):
        figures = [n for n in self.gallery_nodes if n.tag == "figure"]
        self.assertEqual(len(figures), 54)
        buttons = [n for n in self.gallery_nodes if n.tag == "button"]
        self.assertEqual(len(buttons), TOTAL_GO + DEMO_BUTTONS)
        enabled = [n for n in buttons if "disabled" not in n.attrs]
        self.assertEqual(enabled, [], "gallery còn button enabled (Tab chết)")
        for node in self.gallery_nodes:
            if "tabindex" in node.attrs:
                # Chỉ tiêu đề màn 30 tabindex="-1" (không vào thứ tự Tab).
                self.assertEqual(node.attrs["tabindex"], "-1")
                self.assertIn("data-focus-first", node.attrs)
        gallery_go = [n for n in self.gallery_nodes if "data-go" in n.attrs]
        self.assertEqual(len(gallery_go), TOTAL_GO)

    def test_focus_visible_css(self):
        for html in (self.prototype, self.gallery):
            style = re.search(r"<style>(.*?)</style>", html, re.S).group(1)
            self.assertIn(":focus-visible", style)
            self.assertIn(":where(.phone button)", style)
            self.assertNotRegex(style, r"outline\s*:\s*(none|0)\b")
        self.assertIn("button:disabled", self.gallery)
        self.assertIn("-webkit-text-fill-color:currentColor", self.gallery)

    def test_default_focus_is_safe_on_every_screen(self):
        # Suy điểm focus mặc định như focusFirst: data-focus-first trong
        # view, không thì hotspot đầu tiên. Chốt tên cả 54 màn + denylist.
        marked = collections.defaultdict(list)
        first_hotspot = {}
        for node in self.proto_nodes:
            number = view_number(node)
            if number is None or not in_phone(node):
                continue
            if "data-focus-first" in node.attrs:
                marked[number].append(node)
            if "data-go" in node.attrs and number not in first_hotspot:
                first_hotspot[number] = node
        self.assertEqual(set(marked), FOCUS_FIRST_SCREENS,
                         "màn đánh dấu data-focus-first đổi khác chốt")
        for number in range(1, 55):
            self.assertLessEqual(len(marked[number]), 1,
                                 f"màn {number} nhiều dấu focus-first")
            target = marked[number][0] if marked[number] \
                else first_hotspot[number]
            name = target.accessible_name()
            self.assertEqual(name, EXPECTED_FOCUS_FIRST[number],
                             f"màn {number} focus mặc định {name!r}")
            if target.tag == "button":
                self.assertIsNone(
                    FOCUS_FIRST_DENY.search(name),
                    f"màn {number} focus mặc định vào hành động nguy hiểm: "
                    f"{name!r}")
                self.assertIn("data-go", target.attrs)
                self.assertNotIn("tabindex", target.attrs)
            else:
                # Chỉ màn 30: tiêu đề, Enter không kích hoạt gì, Tab tiếp
                # mới tới Gia hạn/Xóa space một cách chủ động.
                self.assertEqual(number, 30)
                self.assertNotIn("data-go", target.attrs)
                self.assertEqual(target.attrs.get("tabindex"), "-1")
        gallery_marked = [n for n in self.gallery_nodes
                          if "data-focus-first" in n.attrs]
        self.assertEqual(len(gallery_marked), len(FOCUS_FIRST_SCREENS))

    def test_inactive_views_hidden(self):
        # HTML tĩnh: mọi view hidden; show(n) lúc chạy bỏ hidden đúng view
        # active và đặt lại hidden cho mọi view còn lại (nguyên văn dòng JS,
        # mutation bỏ logic ẩn view sẽ đỏ ở đây).
        views = [n for n in self.proto_nodes if "view" in n.classes]
        self.assertEqual(len(views), 54)
        for view in views:
            self.assertIn("hidden", view.attrs,
                          f"view {view.attrs.get('id')} không hidden tĩnh")
        self.assertIn(
            "document.querySelectorAll('.view')"
            ".forEach(v=>v.hidden=v.id!=='v'+n);",
            self.prototype)

    def test_back_close_icon_labels_match_semantics(self):
        # Icon back phải tên Quay lại..., icon x phải tên Đóng... (đổi nhãn
        # trong hdr là đỏ, kể cả khi tên vẫn không rỗng/duy nhất).
        seen = collections.Counter()
        for node in self.phone_buttons:
            hrefs = [d.attrs.get("href") for d in descendants(node)
                     if d.tag == "use"]
            for href, prefix in (("#back", "Quay lại"), ("#x", "Đóng")):
                if href in hrefs:
                    seen[href] += 1
                    self.assertTrue(
                        node.accessible_name().startswith(prefix),
                        f"màn {view_number(node)} icon {href} nhưng tên "
                        f"{node.accessible_name()!r}")
        self.assertGreater(seen["#back"], 0)
        self.assertGreater(seen["#x"], 0)

    def test_keyboard_focus_management_js_present(self):
        # Nguyên văn focusFirst: ưu tiên data-focus-first, fallback hotspot
        # đầu tiên — mutation focus phần tử thứ N/index khác sẽ đỏ ở đây.
        # Chỉ kiểm tra tĩnh; hành vi thật cần trình duyệt.
        self.assertIn("e.detail===0", self.prototype)
        self.assertIn(
            "function focusFirst(n){const v=document.querySelector('#v'+n);"
            "const f=v.querySelector('[data-focus-first]')"
            "||v.querySelector('[data-go]');if(f)f.focus();}",
            self.prototype)


if __name__ == "__main__":
    unittest.main()
