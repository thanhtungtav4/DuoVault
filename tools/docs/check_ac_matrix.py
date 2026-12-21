#!/usr/bin/env python3
"""Checker cấu trúc cho docs/process/ac-traceability.md.

Checker chỉ kiểm được cấu trúc và tính tồn tại cơ học: đúng 69 hàng,
trích dẫn trỏ tới ``#[test] fn`` thật (không ``#[ignore]``, không bị
``#[cfg(...)]`` tắt/không chắc chắn bật dưới ``cargo test``, không nằm
trong comment/chuỗi/macro), bằng chứng ``có test``/``đạt`` đúng một bộ
commit/môi trường/ngày, commit là tổ tiên của HEAD, ngày nằm giữa ngày
commit và hôm nay, đếm/thống kê trích dẫn khớp header, không tuyên bố
đạt/tick G4 trong prose/phụ lục khi hàng chưa đạt.

Giới hạn (cần review người, checker KHÔNG chứng minh được): mệnh đề
trong ngoặc có thật sự được test đỡ hay không, ``domain-phủ-chính`` có
thật phủ phần lớn mệnh đề hay không, artifact E2E/commit/môi trường có
liên quan và xác thực hay không, và ``đạt`` có thật đủ mọi mệnh đề §17
hay không. Xanh ở đây không phải bằng chứng tuyệt đối không overclaim.

Chạy: python3 tools/docs/check_ac_matrix.py [đường-dẫn-ma-trận] [gốc-repo]
Thoát 0 khi xanh, 1 khi có lỗi (in từng lỗi).
"""
import datetime
import hashlib
import os
import re
import subprocess
import sys
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_MATRIX = os.path.join(ROOT, "docs", "process", "ac-traceability.md")

STATUSES = ["domain-phủ-chính", "domain-một-phần", "—", "có test", "đạt"]
DOMAIN_STATUSES = {"domain-một-phần", "domain-phủ-chính"}
EVIDENCE_STATUSES = {"có test", "đạt"}
DAT_REST = "Không còn phần thiếu."
DAT_BLOCKER = "Không còn chặn."
MIN_CLAUSE_VISIBLE = 20
MIN_REST_VISIBLE = 40
MIN_ENV_VISIBLE = 20

CITATION = re.compile(r"(backend/domain/src/[a-z0-9_]+\.rs)::([a-z0-9_]+)")
CITATION_CELL = re.compile(
    r"^`backend/domain/src/[a-z0-9_]+\.rs::[a-z0-9_]+` \([^()]+\)"
    r"(?:; `backend/domain/src/[a-z0-9_]+\.rs::[a-z0-9_]+` \([^()]+\))*$"
)
COUNT_LINE = re.compile(
    r"^Đếm trạng thái: domain-phủ-chính (\d+) · domain-một-phần (\d+) · "
    r"— (\d+) · có test (\d+) · đạt (\d+) \(tổng (\d+)\)\.$",
    re.M,
)
STATS_LINE = re.compile(
    r"^Trích dẫn test domain: tổng (\d+) · duy nhất (\d+) · "
    r"lượt dùng lại (\d+) · trích dẫn dùng ở nhiều hàng (\d+)\.$",
    re.M,
)
# Đúng một bộ bằng chứng, đúng thứ tự, không chữ thừa:
# commit: <40 hex thường>; môi trường: <mô tả không chứa ;>; ngày: <YYYY-MM-DD>
EVIDENCE_CELL = re.compile(
    r"^commit: ([0-9a-f]{40}); môi trường: ([^;]+); ngày: (\d{4}-\d{2}-\d{2})$"
)
BLOCKER_CODE = re.compile(r"\b(G1|G2|TB|PV)\b")
ISSUE = re.compile(r"^(#\d+)?$")
# Ký tự vô hình/format/control (trừ \n): zero-width, bidi, BOM, soft hyphen...
INVISIBLE = re.compile(
    "[\u0000-\u0008\u000b-\u001f\u007f\u00ad\u061c\u180e"
    "\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]"
)
AC_LIKE = re.compile(r"(?i)\bAC\s*[-–—]\s*\d")
ROW_LINE = re.compile(r"^\| AC-\d{2} \|")


def split_cells(line):
    """Tách một dòng bảng Markdown thành các ô đã strip (dùng chung
    generator/tester, tránh mỗi nơi tự tách một kiểu)."""
    return [c.strip() for c in line.strip().strip("|").split("|")]


def visible_len(text):
    """Độ dài nhìn thấy: bỏ ký tự vô hình và khoảng trắng."""
    return len(re.sub(r"\s", "", INVISIBLE.sub("", text)))


def today():
    try:
        from zoneinfo import ZoneInfo

        return datetime.datetime.now(ZoneInfo("Asia/Ho_Chi_Minh")).date()
    except Exception:
        return datetime.date.today()


# --------------------------------------------------------------------------
# Đường dẫn: containment trong repo + từ chối symlink từng thành phần
# --------------------------------------------------------------------------

def path_safety_error(root, relpath):
    """None nếu relpath an toàn trong root; chuỗi lỗi nếu symlink/thoát repo.

    Kiểm từng thành phần dưới root: symlink ở thư mục hay file đều từ chối,
    và realpath cuối phải nằm trong realpath của root.
    """
    root_real = os.path.realpath(root)
    if os.path.isabs(relpath):
        return f"đường dẫn tuyệt đối {relpath!r} không được phép"
    cur = root
    for part in relpath.split("/"):
        if part in ("", ".", ".."):
            return f"thành phần đường dẫn {part!r} trong {relpath!r} không được phép"
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return f"{relpath} chứa symlink tại {os.path.relpath(cur, root)}"
    real = os.path.realpath(cur)
    if os.path.commonpath([root_real, real]) != root_real:
        return f"{relpath} thoát khỏi repo (realpath {real})"
    return None


# --------------------------------------------------------------------------
# Parse Rust đủ để từ chối PoC: comment lồng, chuỗi thường/raw/byte, char,
# #[ignore], #[cfg(...)] trên fn/module bao, #![cfg(...)], cfg_attr, macro.
# --------------------------------------------------------------------------

def _blank(src, start, end):
    return "".join("\n" if c == "\n" else " " for c in src[start:end])


_SPECIAL = re.compile(r"//|/\*|(?:br|r)(#+)\"|(?:br|r)\"|b\"|b'|\"|'")
_CHAR = re.compile(r"(?:b)?'(?:\\(?:u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])'")
_STRING = re.compile(r'"(?:\\.|[^"\\])*"', re.S)


def sanitize_rust(src):
    """Thay comment/chuỗi/char bằng khoảng trắng (giữ \\n) để nội dung trong
    đó không giả được #[test] fn hay ngoặc đóng/mở scope. Quét bằng regex
    tìm điểm đặc biệt kế tiếp để chạy nhanh trên file domain lớn."""
    out = []
    i, n = 0, len(src)
    while i < n:
        m = _SPECIAL.search(src, i)
        if not m:
            out.append(src[i:])
            break
        start = m.start()
        tok = m.group(0)
        # r/br chỉ mở raw string khi không phải đuôi định danh.
        if tok[0] in "rb" and start > 0 and (src[start - 1].isalnum() or src[start - 1] == "_"):
            out.append(src[i:m.end()])
            i = m.end()
            continue
        if tok in ("'", "b'"):
            cm = _CHAR.match(src, start)
            if not cm or (start > 0 and (src[start - 1].isalnum() or src[start - 1] == "_")):
                out.append(src[i:start + 1])  # lifetime, giữ nguyên
                i = start + 1
                continue
            out.append(src[i:start])
            out.append(_blank(src, start, cm.end()))
            i = cm.end()
            continue
        out.append(src[i:start])
        if tok == "//":
            j = src.find("\n", start)
            j = n if j == -1 else j
        elif tok == "/*":
            depth, j = 1, start + 2
            while j < n and depth:
                nxt_open = src.find("/*", j)
                nxt_close = src.find("*/", j)
                if nxt_close == -1:
                    j = n
                    break
                if nxt_open != -1 and nxt_open < nxt_close:
                    depth += 1
                    j = nxt_open + 2
                else:
                    depth -= 1
                    j = nxt_close + 2
        elif tok.endswith('"') and tok[0] in "rb" and not tok.startswith('b"'):
            hashes = m.group(1) or ""
            close = '"' + hashes
            j = src.find(close, m.end())
            j = n if j == -1 else j + len(close)
        else:  # chuỗi thường hoặc byte string
            sm = _STRING.match(src, m.end() - 1)
            j = sm.end() if sm else n
        out.append(_blank(src, start, j))
        i = j
    return "".join(out)


TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d[0-9A-Za-z_.]*|::|->|=>|.")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _tokens(src):
    return [t for t in TOKEN.findall(src) if not t.isspace()]


def _cfg_eval(tokens, pos):
    """Đánh giá biểu thức cfg ba trị: True chắc bật dưới cargo test,
    False chắc tắt, None không chắc (feature/target/...). Trả (giá trị, pos)."""
    if pos >= len(tokens):
        return None, pos
    tok = tokens[pos]
    if tok in ("any", "all", "not") and pos + 1 < len(tokens) and tokens[pos + 1] == "(":
        pos += 2
        values = []
        while pos < len(tokens) and tokens[pos] != ")":
            if tokens[pos] == ",":
                pos += 1
                continue
            value, pos = _cfg_eval(tokens, pos)
            values.append(value)
        pos += 1  # bỏ ')'
        if tok == "any":
            if any(v is True for v in values):
                return True, pos
            return (False if all(v is False for v in values) else None), pos
        if tok == "all":
            if any(v is False for v in values):
                return False, pos
            return (True if all(v is True for v in values) else None), pos
        if len(values) != 1 or values[0] is None:
            return None, pos
        return (not values[0]), pos
    # Lá: `test` chắc đúng; tên khác, name = "..." (chuỗi đã bị blank),
    # name(...) đều không chắc.
    pos += 1
    if pos < len(tokens) and tokens[pos] == "=":
        pos += 1
        if pos < len(tokens) and tokens[pos] not in (",", ")"):
            pos += 1
        return None, pos
    if pos < len(tokens) and tokens[pos] == "(":
        depth = 0
        while pos < len(tokens):
            if tokens[pos] == "(":
                depth += 1
            elif tokens[pos] == ")":
                depth -= 1
                if depth == 0:
                    pos += 1
                    break
            pos += 1
        return None, pos
    return (True if tok == "test" else None), pos


def _attrs_ok(attrs):
    """attrs: list token-list của từng #[...]. Từ chối ignore, cfg_attr,
    và mọi cfg không chắc chắn bật dưới cargo test."""
    for attr in attrs:
        if not attr:
            return False
        if attr[0] == "ignore" or attr[0] == "cfg_attr":
            return False
        if attr[0] == "cfg":
            if len(attr) < 3 or attr[1] != "(" or attr[-1] != ")":
                return False
            value, pos = _cfg_eval(attr, 2)
            if value is not True or pos != len(attr) - 1:
                return False
    return True


def valid_test_names(src):
    """Tập tên fn là #[test] thật, chạy được, trực tiếp trong module.

    Từ chối: #[ignore], cfg tắt/không chắc trên fn hoặc module bao,
    #![cfg(...)] tắt/không chắc, cfg_attr, fn lồng trong fn/impl/macro,
    và tên trùng nhiều #[test] fn (trích dẫn mơ hồ).
    """
    tokens = _tokens(sanitize_rust(src))
    candidates = []  # (tên, hợp lệ)
    scopes = [{"kind": "module", "ok": True}]  # gốc file
    pending = []       # attribute đang chờ item kế tiếp
    prefix = []        # pub/async/const/... trước fn
    paren = bracket = 0
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "#" and i + 1 < len(tokens) and tokens[i + 1] in ("[", "!"):
            inner_attr = tokens[i + 1] == "!"
            start = i + 3 if inner_attr else i + 2
            if inner_attr and (i + 2 >= len(tokens) or tokens[i + 2] != "["):
                i += 1
                continue
            depth, j = 1, start
            while j < len(tokens) and depth:
                if tokens[j] == "[":
                    depth += 1
                elif tokens[j] == "]":
                    depth -= 1
                j += 1
            attr = tokens[start:j - 1]
            if inner_attr:
                if not _attrs_ok([attr]):
                    scopes[-1]["ok"] = False
            else:
                pending.append(attr)
            i = j
            continue
        if tok == "(":
            paren += 1
        elif tok == ")":
            paren = max(0, paren - 1)
        elif tok == "[":
            bracket += 1
        elif tok == "]":
            bracket = max(0, bracket - 1)
        elif tok == "{":
            scopes.append({"kind": "other", "ok": False})
            pending, prefix = [], []
        elif tok == "}":
            if len(scopes) > 1:
                scopes.pop()
            pending, prefix = [], []
        elif tok == ";":
            pending, prefix = [], []
        elif tok == "mod" and paren == 0 and bracket == 0:
            # mod tên { ... } hoặc mod tên;
            if i + 2 < len(tokens) and tokens[i + 2] == "{":
                scopes.append({"kind": "module", "ok": _attrs_ok(pending)})
                pending, prefix = [], []
                i += 3
                continue
            pending, prefix = [], []
        elif tok == "fn" and i + 1 < len(tokens) and _IDENT.fullmatch(tokens[i + 1]):
            is_test = any(attr == ["test"] for attr in pending)
            if is_test:
                valid = (
                    _attrs_ok(pending)
                    and not ({"async", "const", "unsafe", "extern"} & set(prefix))
                    and paren == 0 and bracket == 0
                    and all(s["kind"] == "module" and s["ok"] for s in scopes)
                )
                candidates.append((tokens[i + 1], valid))
            pending, prefix = [], []
            i += 2
            continue
        elif _IDENT.fullmatch(tok):
            prefix.append(tok)
        i += 1
    counts = Counter(name for name, _ in candidates)
    return {
        name for name, valid in candidates if valid and counts[name] == 1
    }


_FILE_CACHE = {}


def test_exists(root, relpath, name, cache):
    if relpath not in cache:
        if path_safety_error(root, relpath):
            cache[relpath] = None
        else:
            path = os.path.join(root, relpath)
            if os.path.isfile(path):
                with open(path, "rb") as f:
                    data = f.read()
                # Cache theo hash nội dung: checker chạy lại trong cùng
                # tiến trình (unittest) không parse lại file domain lớn,
                # mà nội dung đổi thì hash đổi, không bao giờ stale.
                key = (os.path.realpath(path), hashlib.sha256(data).hexdigest())
                if key not in _FILE_CACHE:
                    _FILE_CACHE[key] = valid_test_names(data.decode("utf-8"))
                cache[relpath] = _FILE_CACHE[key]
            else:
                cache[relpath] = None
    names = cache[relpath]
    return names is not None and name in names


# --------------------------------------------------------------------------
# Bằng chứng có test/đạt
# --------------------------------------------------------------------------

def _git(root, *args):
    try:
        return subprocess.run(
            ["git", "-C", root, *args], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def commit_info(root, commit_hash):
    """(tồn tại, là tổ tiên HEAD, ngày commit) hoặc None nếu không kiểm được."""
    head = _git(root, "cat-file", "-e", "HEAD^{commit}")
    if head is None or head.returncode != 0:
        return None
    exists = _git(root, "cat-file", "-e", f"{commit_hash}^{{commit}}")
    if exists is None:
        return None
    if exists.returncode != 0:
        return (False, False, None)
    ancestor = _git(root, "merge-base", "--is-ancestor", commit_hash, "HEAD")
    if ancestor is None or ancestor.returncode not in (0, 1):
        return None
    shown = _git(root, "show", "-s", "--format=%cs", commit_hash)
    if shown is None or shown.returncode != 0:
        return None
    try:
        commit_date = datetime.date.fromisoformat(shown.stdout.strip())
    except ValueError:
        return None
    return (True, ancestor.returncode == 0, commit_date)


def evidence_errors(ac, status, test, root):
    m = EVIDENCE_CELL.match(test)
    if not m:
        return [
            f"{ac}: trạng thái {status} cần đúng một bộ bằng chứng theo format chặt "
            "'commit: <40 hex thường>; môi trường: <mô tả>; ngày: <YYYY-MM-DD>' "
            "(đúng thứ tự, không trùng trường, không chữ thừa)"
        ]
    commit_hash, env, day = m.groups()
    errors = []
    if re.search(r"commit:|môi trường:|ngày:", env):
        errors.append(f"{ac}: môi trường chứa nhãn trường trùng, từ chối")
    env_len = visible_len(env)
    if env_len < MIN_ENV_VISIBLE:
        errors.append(
            f"{ac}: môi trường quá ngắn ({env_len} ký tự nhìn thấy, "
            f"cần ≥{MIN_ENV_VISIBLE})"
        )
    try:
        evidence_date = datetime.date.fromisoformat(day)
    except ValueError:
        errors.append(f"{ac}: ngày {day} không phải ngày lịch thật")
        evidence_date = None
    if evidence_date and evidence_date > today():
        errors.append(f"{ac}: ngày bằng chứng {day} ở tương lai (hôm nay {today()})")
    info = commit_info(root, commit_hash)
    if info is None:
        errors.append(
            f"{ac}: không kiểm được commit {commit_hash} bằng git "
            "(thiếu git hoặc gốc không phải repo), từ chối"
        )
    else:
        exists, ancestor, commit_date = info
        if not exists:
            errors.append(f"{ac}: commit {commit_hash} không tồn tại trong repo")
        elif not ancestor:
            errors.append(
                f"{ac}: commit {commit_hash} không phải tổ tiên của HEAD "
                "(commit thật nhưng không thuộc lịch sử này không tính)"
            )
        elif evidence_date and evidence_date < commit_date:
            errors.append(
                f"{ac}: ngày bằng chứng {day} trước ngày commit {commit_date}"
            )
    return errors


# --------------------------------------------------------------------------
# Hàng và prose
# --------------------------------------------------------------------------

def parse_rows(text):
    rows, errors = [], []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "|" in line and AC_LIKE.search(line):
            if not ROW_LINE.match(line):
                errors.append(
                    f"dòng {lineno}: giống hàng AC nhưng không parse được: {line.strip()!r}"
                )
                continue
            cells = split_cells(line)
            if len(cells) != 8 or not re.fullmatch(r"AC-\d{2}", cells[0]):
                errors.append(
                    f"dòng {lineno}: hàng AC có {len(cells)} ô/định dạng sai, cần 8 ô "
                    "và AC hai chữ số (cấm ký tự | trong ô điền tay)"
                )
                continue
            rows.append(cells)
    return rows, errors


_BLOCKER_PRE_NEGATED = re.compile(
    r"không còn|không bị chặn|không chặn|không có chặn|no longer|not blocked", re.I
)
_BLOCKER_POST_NEGATED = re.compile(r"đã gỡ|đã xong|đã hết|hết chặn|unblocked", re.I)


def blocker_codes(blocker):
    """Mã chặn còn hiệu lực. Phủ định trước mã trong cùng đoạn ';'
    ('không còn chặn: G1') và phủ định sau mã ('G1 đã xong') đều làm mã
    không tính; mã ở đoạn ';' khác vẫn tính."""
    codes = set()
    for segment in blocker.split(";"):
        pre = [m.start() for m in _BLOCKER_PRE_NEGATED.finditer(segment)]
        post = [m.start() for m in _BLOCKER_POST_NEGATED.finditer(segment)]
        for m in BLOCKER_CODE.finditer(segment):
            if any(pos < m.start() for pos in pre):
                continue
            if any(pos > m.start() for pos in post):
                # Phủ định sau chỉ áp cho mã ngay trước nó trong đoạn:
                # 'G1 đã xong, PV còn chặn' thì PV vẫn tính.
                between = segment[m.end():min(p for p in post if p > m.start())]
                if not BLOCKER_CODE.search(between):
                    continue
            codes.add(m.group(1))
    return codes


def citation_errors(ac, test, root, cache):
    errors = []
    if not CITATION_CELL.match(test):
        errors.append(
            f"{ac}: cột Test domain phải đúng format "
            "'`backend/domain/src/<file>.rs::<test>` (mệnh đề)' nối bằng '; ', "
            "không chữ thừa"
        )
    matches = list(CITATION.finditer(test))
    citations = [(m.group(1), m.group(2)) for m in matches]
    for citation, n in Counter(citations).items():
        if n > 1:
            errors.append(
                f"{ac}: trích dẫn {citation[0]}::{citation[1]} trùng {n} lần trong hàng"
            )
    clauses = re.findall(r"`backend/domain/src/[a-z0-9_]+\.rs::[a-z0-9_]+` \(([^()]*)\)", test)
    for clause in clauses:
        clause_len = visible_len(clause)
        if clause_len < MIN_CLAUSE_VISIBLE:
            errors.append(
                f"{ac}: mệnh đề §17 trong ngoặc quá ngắn "
                f"({clause_len} ký tự nhìn thấy, cần ≥{MIN_CLAUSE_VISIBLE}): {clause!r}"
            )
    for path, name in citations:
        safety = path_safety_error(root, path)
        if safety:
            errors.append(f"{ac}: trích dẫn {path}::{name} bị từ chối: {safety}")
        elif not test_exists(root, path, name, cache):
            errors.append(
                f"{ac}: trích dẫn {path}::{name} không phải #[test] fn thật chạy được "
                "(không tồn tại, #[ignore], bị cfg tắt/không chắc bật, hoặc nằm trong "
                "comment/chuỗi/macro/module bị cfg)"
            )
    return errors, citations


# Động từ tuyên bố đạt: AC-xx và động từ cùng câu (bất kể thứ tự:
# "AC-61 hoàn tất" hay "Hoàn tất AC-61") đều là tuyên bố, kể cả
# paraphrase finished/met/satisfied/fulfilled/hoàn thiện/hoàn chỉnh/
# finalized/finalised/green/xanh/ticked, "đã/được tick".
# "thông qua"/"nghiệm thu"/"tick" chỉ bắt dạng có "đã (được)"/"được"
# đứng trước hoặc "(được) rồi" đứng sau: dạng trần là "qua/via"
# ("kiểm chứng thông qua test") hoặc danh từ tiêu đề ("tiêu chí
# nghiệm thu"), không phải tuyên bố. Giữa trợ từ và động từ cho phép
# chèn GIỚI HẠN tối đa hai đơn vị phó từ/tác nhân thuộc whitelist dưới
# đây: "đã chính thức thông qua", "được chính thức nghiệm thu/tick",
# "đã được hội đồng nghiệm thu", "được Smith tick". Giữa động từ với
# "rồi" cho phép tối đa hai phó từ whitelist, và quanh TỪNG phó từ
# (trước/giữa/sau, kể cả cả hai phía cùng lúc) cho phép chèn trợ từ
# "đã"/"được" (mỗi khe tối đa hai trợ từ, để bắt cả cặp "đã được"/
# "được đã" chen lẫn): "thông qua chính thức thật sự rồi", "thông qua
# được chính thức được thật sự được rồi", "thông qua đã chính thức
# thật sự rồi", "thông qua chính thức đã thật sự rồi". Whitelist
# (không phải từ bất kỳ) để "được kiểm chứng/xác minh thông qua test"
# (via) và "theo tiêu chí nghiệm thu" vẫn xanh. Whitelist gồm cả
# ngay/liền/thật/chắc chắn/hẳn hoi (hẳn hoi trước hẳn, thật sự trước
# thật): "thông qua ngay/chắc chắn/hẳn hoi rồi", "đã hẳn hoi thông qua".
# Thêm ngay lập tức/lập tức/tức thì/đàng hoàng/dứt khoát/rõ ràng/quả
# thật/đích thực/chắc hẳn/rốt cuộc/trọn vẹn/triệt để, cụm dài trước cụm
# ngắn (ngay lập tức trước lập tức/ngay, quả thật trước thật, chắc hẳn
# trước hẳn) để cụm dài khớp trọn một khe: "thông qua ngay lập tức thật
# rồi", "đã rõ ràng thông qua". Thêm ngay tức khắc/tức khắc/tức thời/
# quả quyết/kiên quyết, cụm dài trước cụm ngắn (ngay tức khắc trước
# tức khắc/ngay) để cụm dài khớp trọn một khe: "thông qua ngay tức khắc
# thật rồi", "đã kiên quyết thông qua". Thêm quyết đoán/cương quyết/
# kiên định/quyết liệt: "thông qua quyết đoán thật rồi", "đã kiên định
# thông qua".
# Mọi cụm nhiều âm tiết dùng \s+ để "thông  qua"/"nghiệm\tthu"/
# "hoàn  thành" không lách được.
_ADVERB_INSERT = (
    r"(?:chính\s+thức|thật\s+sự|thực\s+sự|hoàn\s+toàn|cuối\s+cùng"
    r"|đầy\s+đủ|trực\s+tiếp|công\s+khai|hẳn\s+hoi|chắc\s+hẳn|hẳn|luôn"
    r"|âm\s+thầm|lặng\s+lẽ|ngay\s+lập\s+tức|ngay\s+tức\s+khắc|lập\s+tức"
    r"|tức\s+khắc|tức\s+thời|tức\s+thì|đàng\s+hoàng|dứt\s+khoát|rõ\s+ràng"
    r"|quả\s+thật|quả\s+quyết|kiên\s+quyết|quyết\s+đoán|cương\s+quyết"
    r"|kiên\s+định|quyết\s+liệt|đích\s+thực"
    r"|rốt\s+cuộc|trọn\s+vẹn|triệt\s+để|ngay|liền|thật|chắc\s+chắn)"
)
_AGENT_INSERT = (
    r"(?:hội\s+đồng(?:\s+quản\s+trị)?|ban\s+giám\s+đốc|lãnh\s+đạo"
    r"|quản\s+trị\s+viên|smith|ember|admin|reviewer|tester)"
)
_INSERT = (
    rf"(?:{_ADVERB_INSERT}|{_AGENT_INSERT})"
    rf"(?:\s+(?:{_ADVERB_INSERT}|{_AGENT_INSERT}))?"
)
_PASS_VERB = r"(?:thông\s+qua|nghiệm\s+thu|tick)\b"
# Khe trợ từ quanh từng phó từ trong dạng động từ-rồi: tối đa hai trợ
# từ "đã"/"được" mỗi khe (trước/giữa/sau phó từ, kể cả cả hai phía).
_ROI_PARTICLE = r"(?:(?:đã|được)\s+){0,2}"
# Tuyên bố thông qua/nghiệm thu/tick dùng chung AC và G4 (một pattern,
# tránh hai nơi lệch nhau): trợ từ [chèn] động từ, hoặc động từ
# [trợ từ đã/được] (phó từ whitelist [trợ từ đã/được]){0,2} rồi
# ("tick rồi", "thông qua được rồi", "thông qua chính thức thật sự
# rồi", "thông qua được chính thức được thật sự được rồi", "thông qua
# đã chính thức thật sự rồi").
_PASS_CLAIM = (
    rf"(?:(?:đã\s+(?:{_INSERT}\s+)?(?:được\s+)?(?:{_INSERT}\s+)?"
    rf"|được\s+(?:{_INSERT}\s+)?){_PASS_VERB}"
    rf"|{_PASS_VERB}\s+(?:{_ROI_PARTICLE}"
    rf"(?:{_ADVERB_INSERT}\s+{_ROI_PARTICLE}){{0,2}})?rồi\b)"
)
_HOAN_CLAIM = r"hoàn\s+(?:thành|tất|thiện|chỉnh)\b"
_CLAIM_VERB = re.compile(
    rf"\b(?:{_HOAN_CLAIM}|{_PASS_CLAIM}"
    r"|đạt|xong|passed|completed?|done|achieved|finished"
    r"|met|satisfied|fulfilled|finali[sz]ed|green|xanh|ticked)\b"
)
_AC_ID = re.compile(r"\bac-\d{2}\b")
# Phủ định chỉ tính khi SÁT động từ (chỉ chen trợ từ/phó từ phủ định quen
# thuộc): "chưa hoàn tất", "không đạt", "chưa được hoàn tất",
# "chưa hoàn thiện", "chưa hoàn chỉnh", "is not complete",
# "is not fulfilled", "is not finalized", "has not been achieved",
# "chưa hoàn tất AC-61". Riêng "thông qua"/"nghiệm thu"/"tick" thì
# dạng phủ định trung thực là "chưa (được) thông qua"/"chưa (được)
# nghiệm thu"/"chưa (được) tick", kể cả có chèn giới hạn: "chưa được
# chính thức thông qua", "chưa được hội đồng nghiệm thu", "chưa được
# Smith tick" khớp cụm tuyên bố ở "được ..." nhưng phủ định "chưa"
# sát ngay trước nên không tính; "chưa chính thức được thông qua"/
# "chưa chính thức hoàn thành" thì phó từ chèn nằm giữa phủ định và
# cụm tuyên bố nên cũng phải tính là phủ định sát. Dạng động từ-rồi
# cũng vậy: "chưa thông qua chính thức thật sự rồi"/"chưa thông qua
# được chính thức được thật sự được rồi"/"chưa thông qua đã chính thức
# thật sự rồi" khớp ở động từ nhưng "chưa" sát trước nên xanh.
# Phó từ luôn/âm thầm/lặng lẽ/chắc chắn/ngay/liền/thật/hẳn hoi (hẳn hoi
# trước hẳn, thật sự trước thật) chen giữa phủ định và động từ/cụm tuyên
# bố cũng là phủ định sát: "chưa luôn được thông qua", "chưa chắc chắn
# hoàn thành", "chưa hẳn hoi thông qua rồi" vẫn xanh. Ngay lập tức/lập
# tức/tức thì/đàng hoàng/dứt khoát/rõ ràng/quả thật/đích thực/chắc hẳn/
# rốt cuộc/trọn vẹn/triệt để cũng vậy, cụm dài trước cụm ngắn (ngay lập
# tức trước lập tức/ngay, quả thật trước thật, chắc hẳn trước hẳn):
# "chưa ngay lập tức được thông qua", "chưa rõ ràng hoàn thành" xanh.
# Ngay tức khắc/tức khắc/tức thời/quả quyết/kiên quyết cũng vậy, cụm
# dài trước cụm ngắn (ngay tức khắc trước tức khắc/ngay): "chưa ngay
# tức khắc được thông qua", "chưa kiên quyết hoàn thành" xanh. Quyết
# đoán/cương quyết/kiên định/quyết liệt cũng vậy: "chưa quyết đoán được
# thông qua", "chưa kiên định hoàn thành" xanh.
# Phủ định ở xa không che tuyên bố: "Không chỉ AC-61 hoàn tất.",
# "Chưa kể AC-61 đã hoàn tất." vẫn đỏ.
_NEGATED_BEFORE_VERB = re.compile(
    r"(?:\b(?:không|chưa|chẳng|chả|not|never|no\s+longer)"
    r"|\b[a-z]+n['’]t)"
    r"(?:\s+(?:hề|từng|được|thật\s+sự|thực\s+sự|hẳn\s+hoi|chắc\s+hẳn|hẳn"
    r"|bao\s+giờ|chính\s+thức|hoàn\s+toàn|cuối\s+cùng|đầy\s+đủ"
    r"|trực\s+tiếp|công\s+khai|luôn|âm\s+thầm|lặng\s+lẽ|ngay\s+lập\s+tức"
    r"|ngay\s+tức\s+khắc|lập\s+tức|tức\s+khắc|tức\s+thời|tức\s+thì"
    r"|đàng\s+hoàng|dứt\s+khoát|rõ\s+ràng|quả\s+thật|quả\s+quyết"
    r"|kiên\s+quyết|quyết\s+đoán|cương\s+quyết|kiên\s+định|quyết\s+liệt"
    r"|đích\s+thực|rốt\s+cuộc|trọn\s+vẹn|triệt\s+để"
    r"|chắc\s+chắn|ngay"
    r"|liền|thật|yet|been|fully|ever))*\s*$"
)


def _negated_before(low, pos):
    """True nếu ngay trước vị trí pos là phủ định sát động từ tại pos."""
    return bool(_NEGATED_BEFORE_VERB.search(low[:pos]))


def _segment(low, pos, separators):
    """Đoạn chứa pos, cắt bởi ký tự trong separators (câu/mệnh đề)."""
    start = max(low.rfind(sep, 0, pos) for sep in separators) + 1
    ends = [low.find(sep, pos) for sep in separators]
    ends = [e for e in ends if e != -1]
    return low[start:min(ends) if ends else len(low)]


def _ac_claim(low):
    """AC-xx + động từ tuyên bố cùng câu, động từ không bị phủ định sát."""
    for m in _CLAIM_VERB.finditer(low):
        if _negated_before(low, m.start()):
            continue
        if _AC_ID.search(_segment(low, m.start(), ".")):
            return True
    return False


def _g4_claim(low):
    """Tuyên bố G4 đạt/tick, trừ phủ định sát động từ ("G4 chưa hoàn tất",
    "gate G4 is not complete" là ghi nhận trung thực, không phải tuyên bố;
    "Không chỉ G4 hoàn tất" phủ định ở xa nên vẫn đỏ)."""
    if not re.search(r"\bg4\b", low):
        return False
    # Cụm tuyên bố mạnh cùng dòng với G4. "thông qua"/"nghiệm thu"/
    # "tick" dùng chung _PASS_CLAIM với AC (trợ từ [chèn giới hạn]
    # động từ, hoặc động từ [trợ từ đã/được] (phó từ whitelist
    # [trợ từ đã/được]){0,2} rồi; dạng trần là via/danh từ, xem
    # _CLAIM_VERB).
    for m in re.finditer(
        rf"đã\s+đạt\b|tick\s+xong\b|{_HOAN_CLAIM}|{_PASS_CLAIM}"
        r"|✓|☑|\[x\]|đạt\s+rồi\b|\bpass\b",
        low,
    ):
        if not _negated_before(low, m.start()):
            return True
    # Paraphrase cùng mệnh đề (cắt bởi . hoặc ;), bất kể thứ tự:
    # G4 xong / đã xong G4 / G4 passed / gate G4 complete / G4 green /
    # G4 xanh / G4 achieved / G4 finished / G4 met / G4 satisfied /
    # G4 fulfilled / G4 finalized / G4 finalised / G4 ticked.
    for m in re.finditer(
        r"\b(?:xong|passed|completed?|done|green|xanh|achieved|finished"
        r"|met|satisfied|fulfilled|finali[sz]ed|ticked)\b",
        low,
    ):
        if _negated_before(low, m.start()):
            continue
        if re.search(r"\bg4\b", _segment(low, m.start(), ".;")):
            return True
    # Đạt trước G4 giới hạn số từ chen giữa để header "tuyên bố đạt/tick
    # G4 khi bảng chưa đủ" (dấu /, không phải tuyên bố) không false-positive.
    for m in re.finditer(r"\bđạt(?:\s+[^\s.;:]+){0,4}?\s+g4\b", low):
        if not _negated_before(low, m.start()):
            return True
    return False


def _g4_dat_claim(low):
    """G4 ... đạt / đạt ... 69/69 cùng câu, trừ câu yêu cầu và phủ định
    sát đạt ("G4 chưa đạt" xanh, "Không chỉ G4 đạt" đỏ)."""
    if "yêu cầu" in low:
        return False
    for m in re.finditer(r"\bđạt\b", low):
        if _negated_before(low, m.start()):
            continue
        sentence_start = low.rfind(".", 0, m.start()) + 1
        sentence_end = low.find(".", m.start())
        after = low[m.end():sentence_end if sentence_end != -1 else len(low)]
        if re.search(r"\bg4\b", low[sentence_start:m.start()]) or re.search(
            r"69\s*/\s*69", after
        ):
            return True
    return False


def prose_claim_errors(text, counts):
    """Tuyên bố đạt/tick G4 trong prose/phụ lục khi hàng chưa đạt tương ứng."""
    if counts.get("đạt", 0) == 69:
        return []
    errors = []
    in_appendix = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.startswith("## Phụ lục"):
            in_appendix = True
        if ROW_LINE.match(line):
            continue
        low = line.lower()
        claim = None
        if _g4_claim(low):
            claim = "tuyên bố G4 đã đạt/tick"
        elif _g4_dat_claim(low):
            claim = "tuyên bố G4/69-69 đạt"
        elif re.search(r"(69\s*/\s*69|toàn bộ|tất cả|mọi)\b[^.]*\bđạt\b", low) and not (
            "yêu cầu" in low or "không" in low.split("đạt")[0]
        ):
            claim = "tuyên bố mọi AC đạt"
        elif re.search(r"\bac-\d{2}\b[^.]*\bđã\s+đạt\b", low) or re.search(
            r"\bac-\d{2}\s+đạt\b", low
        ) or _ac_claim(low):
            claim = "tuyên bố một AC đạt ngoài bảng"
        elif in_appendix and (m := re.search(r"đã\s+đạt\b", low)) \
                and "không" not in low[:m.start()] \
                and "chưa" not in low[:m.start()]:
            claim = "phụ lục tuyên bố đã đạt"
        elif re.search(r"trạng thái:\s*`?đạt\b", low):
            claim = "prose ghi trạng thái đạt ngoài bảng"
        elif re.search(r"^\s*[-*]\s*\[x\]", low) and re.search(r"\bg4\b|\bac-\d", low):
            claim = "checkbox tick G4/AC ngoài bảng"
        if claim:
            errors.append(f"dòng {lineno}: {claim} nhưng bảng chưa đủ hàng đạt: {line.strip()!r}")
    return errors


def citation_stats(rows):
    citations = []
    for cells in rows:
        citations.extend(
            f"{p}::{n}" for p, n in CITATION.findall(cells[4])
        )
    freq = Counter(citations)
    return {
        "total": len(citations),
        "unique": len(freq),
        "reuse_turns": len(citations) - len(freq),
        "reused": sum(1 for n in freq.values() if n > 1),
    }


def _declared_line(text, label, pattern):
    """(số dòng chứa nhãn, các match đúng format) của một dòng khai báo
    header; caller tự format lỗi để giữ nguyên thông điệp từng loại."""
    labelled = sum(1 for line in text.splitlines() if label in line)
    return labelled, pattern.findall(text)


def check(text, root):
    """Trả về (errors, counts). counts: Counter trạng thái -> số hàng."""
    errors = []
    invisible = sorted({f"U+{ord(c):04X}" for c in INVISIBLE.findall(text)})
    if invisible:
        errors.append(
            f"Ma trận chứa ký tự vô hình/format/control {invisible}, từ chối"
        )
    rows, row_errors = parse_rows(text)
    errors.extend(row_errors)

    numbers = [int(r[0][3:]) for r in rows]
    for n, c in Counter(numbers).items():
        if c > 1:
            errors.append(f"AC-{n:02d}: trùng {c} hàng")
    if sorted(set(numbers)) != list(range(1, 70)):
        errors.append(
            f"Cần đúng 69 hàng AC-01..AC-69, thấy {len(rows)} hàng "
            f"(thiếu {sorted(set(range(1, 70)) - set(numbers))}, "
            f"thừa {sorted(set(numbers) - set(range(1, 70)))})"
        )

    counts = Counter()
    cache = {}
    for cells in rows:
        ac, milestone, title, issue, test, rest, blocker, status = cells
        if milestone not in ("M1", "M2", "M3", "M4"):
            errors.append(f"{ac}: mốc {milestone!r} không thuộc M1..M4")
        if visible_len(title) < 5:
            errors.append(f"{ac}: tình huống trống/quá ngắn")
        if not ISSUE.match(issue):
            errors.append(f"{ac}: Issue {issue!r} phải trống hoặc đúng '#<số>'")
        if status not in STATUSES:
            errors.append(f"{ac}: trạng thái {status!r} không thuộc enum {STATUSES}")
            continue
        counts[status] += 1

        if status == "đạt":
            if rest != DAT_REST:
                errors.append(
                    f"{ac}: hàng đạt phải ghi Phần còn thiếu đúng {DAT_REST!r}, "
                    f"thấy {rest!r} (còn phần thiếu thì chưa đạt)"
                )
            if blocker != DAT_BLOCKER:
                errors.append(
                    f"{ac}: hàng đạt phải ghi Chặn đúng {DAT_BLOCKER!r}, "
                    f"thấy {blocker!r} (còn chặn thì chưa đạt)"
                )
        else:
            if rest in (DAT_REST, "") or DAT_REST.rstrip(".") in rest:
                errors.append(
                    f"{ac}: Phần còn thiếu mâu thuẫn trạng thái {status}: {rest!r}"
                )
            elif (rest_len := visible_len(rest)) < MIN_REST_VISIBLE:
                errors.append(
                    f"{ac}: Phần còn thiếu quá ngắn ({rest_len} ký tự "
                    f"nhìn thấy, cần ≥{MIN_REST_VISIBLE})"
                )
            codes = blocker_codes(blocker)
            if not codes:
                errors.append(
                    f"{ac}: Chặn {blocker!r} không chứa mã chặn còn hiệu lực nào "
                    "trong {G1, G2, TB, PV} (mã bị phủ định không tính)"
                )
            elif status in DOMAIN_STATUSES and "G1" not in codes:
                errors.append(
                    f"{ac}: hàng domain bắt buộc chặn G1 persistence/API còn hiệu lực, "
                    f"thấy {blocker!r}"
                )

        if status in DOMAIN_STATUSES:
            cit_errors, citations = citation_errors(ac, test, root, cache)
            errors.extend(cit_errors)
            minimum = 2 if status == "domain-phủ-chính" else 1
            if not minimum <= len(citations) <= 3:
                errors.append(
                    f"{ac}: hàng {status} cần {minimum}–3 trích dẫn test domain, "
                    f"thấy {len(citations)}"
                )
        elif status == "—":
            if test:
                errors.append(f"{ac}: hàng — phải để trống cột Test, thấy {test!r}")
        elif status in EVIDENCE_STATUSES:
            errors.extend(evidence_errors(ac, status, test, root))

    count_labelled, matches = _declared_line(text, "Đếm trạng thái:", COUNT_LINE)
    if count_labelled != 1 or len(matches) != 1:
        errors.append(
            f"Cần đúng một dòng đếm trạng thái đúng format, thấy {count_labelled} "
            f"dòng chứa 'Đếm trạng thái:' và {len(matches)} dòng khớp format"
        )
    else:
        header = dict(zip(STATUSES, (int(x) for x in matches[0][:5])))
        total = int(matches[0][5])
        actual = {s: counts.get(s, 0) for s in STATUSES}
        if header != actual or total != len(rows):
            errors.append(
                f"Dòng đếm header {header} tổng {total} không khớp hàng thật "
                f"{actual} tổng {len(rows)}"
            )

    stats_labelled, stats_matches = _declared_line(
        text, "Trích dẫn test domain:", STATS_LINE
    )
    stats = citation_stats(rows)
    if stats_labelled != 1 or len(stats_matches) != 1:
        errors.append(
            "Cần đúng một dòng thống kê trích dẫn đúng format, thấy "
            f"{stats_labelled} dòng chứa 'Trích dẫn test domain:'"
        )
    else:
        declared = tuple(int(x) for x in stats_matches[0])
        actual_stats = (
            stats["total"], stats["unique"], stats["reuse_turns"], stats["reused"]
        )
        if declared != actual_stats:
            errors.append(
                f"Thống kê trích dẫn header {declared} không khớp hàng thật "
                f"{actual_stats} (tổng, duy nhất, lượt dùng lại, dùng ở nhiều hàng)"
            )

    errors.extend(prose_claim_errors(text, counts))
    return errors, counts


def main(argv):
    matrix = argv[1] if len(argv) > 1 else DEFAULT_MATRIX
    root = argv[2] if len(argv) > 2 else ROOT
    with open(matrix, encoding="utf-8") as f:
        errors, counts = check(f.read(), root)
    print(
        "Đếm trạng thái: "
        + " · ".join(f"{s} {counts.get(s, 0)}" for s in STATUSES)
        + f" (tổng {sum(counts.values())})"
    )
    if errors:
        for e in errors:
            print(f"LỖI: {e}")
        return 1
    print(
        "OK: ma trận AC hợp lệ theo quy tắc cấu trúc của checker; "
        "ngữ nghĩa mệnh đề/artifact E2E vẫn cần review người."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
