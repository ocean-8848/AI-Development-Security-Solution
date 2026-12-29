"""Text engine: normalisation, invisible characters, YAML rules, and comparison of names and hosts."""
from __future__ import annotations

import base64
import re
import unicodedata
from bisect import bisect_right
from functools import lru_cache
from pathlib import Path

import yaml

from inspection_runtime.data_types import Finding, Severity, printable
from inspection_runtime.state_store import sha

# Characters that a person does not see and that split or carry text: every format character (Cf) that draws nothing, and
# the ignorable letters that are not Cf. Variation selectors are apart: one after a base is normal, a run of them carries data.
_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, *range(0x2060, 0x2066), 0xFEFF, 0x180E, 0x00AD}
# Blank letters, direction marks and the like: normal in their own script and in character tables, but not between two ASCII characters
_BLANKS = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0, *range(0x206A, 0x2070), *range(0xFFF9, 0xFFFC), *range(0x1D173, 0x1D17B),
           0x200E, 0x200F, 0x061C}
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_LATIN_LOOKALIKE = str.maketrans("аеорсухіјѕԁԛԝАВЕКМНОРСТХІЈЅ", "aeopcyxijsdqwABEKMHOPCTXIJS")
_GREEK_LOOKALIKE = str.maketrans("αγικνορτυχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "ayiknoptuxABEZHIKMNOPTYX")
_MIXED_WORD = re.compile(r"[A-Za-z\u0370-\u03ff]*(?:[A-Za-z][\u0370-\u03ff]|[\u0370-\u03ff][A-Za-z])[A-Za-z\u0370-\u03ff]*")
_GREEK = re.compile(r"[\u0370-\u03ff]")


def _is_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _is_selector(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


_DROP = {cp: None for cp in (*_ZERO_WIDTH, *_BLANKS, *_BIDI, *range(0xE0000, 0xE0080), *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0))}


def _joiner_ok(text: str, i: int) -> bool:
    """ZWJ between two symbols builds an emoji. ZWJ and ZWNJ between letters of Persian, Arabic or an Indic script are spelling."""
    def symbol(j: int) -> bool:
        return 0 <= j < len(text) and (unicodedata.category(text[j]) in ("So", "Sk") or text[j] == "\ufe0f")

    def script(j: int) -> bool:
        return 0 <= j < len(text) and 0x0600 <= ord(text[j]) <= 0x0DFF
    return text[i] == "\u200d" and symbol(i - 1) and symbol(i + 1) or text[i] in "\u200c\u200d" and script(i - 1) and script(i + 1)


def normalise(text: str) -> str:
    """Undo cheap evasion. Keeps newlines, so line numbers stay correct."""
    out = unicodedata.normalize("NFKC", text.translate(_DROP)).translate(_LATIN_LOOKALIKE)
    if _GREEK.search(out):  # only inside a word that also has Latin letters: a Greek word stays Greek
        out = _MIXED_WORD.sub(lambda m: m[0].translate(_GREEK_LOOKALIKE), out)
    return out


def near(a: str, b: str) -> bool:
    """True for a one-character edit, or a difference only in case, separators or lookalike letters."""
    f = lambda s: re.sub(r"[-_.\s]", "", normalise(s)).lower()
    if f(a) == f(b):
        return True
    if abs(len(a) - len(b)) > 1 or min(len(a), len(b)) < 6:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    rest = (a[i + 1:] == b[i:], a[i:] == b[i + 1:], a[i + 1:] == b[i + 1:])
    return any(rest) and not (a[i:i + 1].isdigit() and b[i:i + 1].isdigit())


def host_matches(host: str, patterns: list[str]) -> bool:
    """example.com is this host only. *.example.com is every host below it, and not example.com itself."""
    host = host.rstrip(".").lower()
    return any(host.endswith(p[1:]) if p.startswith("*.") else host == p for p in map(str.lower, patterns))


def hidden_characters(text: str, file: str) -> list[Finding]:
    """One forward pass: runs of tag characters and of variation selectors are measured once, from their first character."""
    tags, bidi, zero, data = [], [], [], []
    i, n = 0, len(text)
    while i < n:
        cp = ord(text[i])
        if cp < 0xAD:
            i += 1
            continue
        start = i
        if _is_tag(cp):
            while i < n and _is_tag(ord(text[i])):
                i += 1
            # England/Scotland/Wales flags are the only legitimate use: black flag + tags.
            flag = 7 if start > 0 and text[start - 1] == "\U0001F3F4" else 0
            tags += range(start + flag, i)
            continue
        if _is_selector(cp):
            while i < n and _is_selector(ord(text[i])):
                i += 1
            if i - start >= 3:
                data += range(start, i)
            elif i - start > 1 or 0 < start and i < n and all(c.isascii() and c.isalpha() for c in (text[start - 1], text[i])):
                zero.append(start)
            continue
        if cp in _BIDI:
            bidi.append(i)
        elif cp in _ZERO_WIDTH and not (cp == 0xFEFF and i == 0) and not _joiner_ok(text, i):
            zero.append(i)
        elif cp in _BLANKS and 0 < i < n - 1 and text[i - 1].isascii() and text[i + 1].isascii():
            zero.append(i)
        i += 1
    out = []
    line = lambda i: text.count("\n", 0, i) + 1
    if tags:
        decoded = "".join(chr(ord(text[i]) - 0xE0000) for i in tags[:400] if 0x20 <= ord(text[i]) - 0xE0000 < 0x7F)
        out.append(Finding("U001", Severity.CRITICAL, "Unicode Tag 隐藏文字", file, line(tags[0]),
                           printable(f"解码内容：{decoded}"), "DEV-05"))
    if data:
        nums = [(cp - 0xFE00 if (cp := ord(text[i])) < 0xE0000 else cp - 0xE0100 + 16) for i in data[:400]]
        decoded = "".join(chr(x) if 0x20 <= x < 0x7F else "·" for x in nums)
        out.append(Finding("U004", Severity.HIGH, "用变体选择符隐藏数据", file, line(data[0]), printable(f"{len(data)} 个字符：{decoded}"), "DEV-05"))
    if bidi:
        out.append(Finding("U002", Severity.HIGH, "双向控制字符", file, line(bidi[0]), f"{len(bidi)} 处", "DEV-05"))
    if zero:
        out.append(Finding("U003", Severity.MEDIUM, "零宽或不可见字符", file, line(zero[0]), f"{len(zero)} 处", "DEV-05"))
    return out


def front_matter(text: str) -> dict:
    """The YAML head of a Markdown file, {} when there is none or it is not valid."""
    m = re.match(r"\ufeff?---[ \t]*\n(.*?)\n---", text.replace("\r\n", "\n"), re.S)
    try:
        doc = yaml.safe_load(m[1]) if m else None
    except Exception:  # a value that does not fit its tag raises nearly anything, such as AttributeError for `!!timestamp x`
        return {}  # the patterns still read the text
    return {str(k): v for k, v in doc.items()} if isinstance(doc, dict) else {}


RULES = Path(__file__).parent / "resources/text_security_rules.yaml"


def rules_revision() -> str:
    """Changes with every change of the rules. A stored result of older rules does not count any more."""
    return sha(RULES.read_bytes())[:12]


@lru_cache(maxsize=1)
def load_rules() -> list[dict]:
    raw = yaml.safe_load(RULES.read_text("utf-8"))
    for r in raw:
        r["compiled"] = [re.compile(p, re.I | re.M) for p in r["patterns"]]
        r["kinds"] = {k: Severity[v.upper()] for k, v in r["kinds"].items()}
    return raw


# ---------- views: the same text as different readers see it. Each is (text, offset -> line, note) ----------

_PROSE = ("doc", "rule", "tool", "skill")
_BLOCK = re.compile(r"\s*(?:[-*+>#|<]|\d+[.)]\s|```|~~~|[\w-]+:(?:\s|$)|$)")  # a line that starts a new block, not one that continues a sentence
_ESCAPED = re.compile(r"\\(?:x([0-9a-f]{2})|u([0-9a-f]{4})|u\{0*([0-9a-f]{2})\})|&#(?:x0*([0-9a-f]{2})|0*(\d{2,3}));", re.I)
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{24,}+(?:\n[ \t]*+[A-Za-z0-9+/_-]{24,}+)*+(?:\n[ \t]*+[A-Za-z0-9+/_-]++)?={0,2}")
_HEX_RUN = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-f]{2}){12,}(?![0-9A-Za-z])", re.I)


def _unescape(m: re.Match) -> str:
    cp = int(m[1] or m[2] or m[3] or m[4], 16) if not m[5] else int(m[5])
    return chr(cp) if 0x20 <= cp < 0x7F else m[0]


class _Lines:
    """Text built from pieces, each with the line it came from."""

    def __init__(self) -> None:
        self.parts, self.starts, self.lines, self.size = [], [], [], 0

    def add(self, piece: str, line: int) -> None:
        self.starts.append(self.size)
        self.lines.append(line)
        self.parts.append(piece)
        self.size += len(piece)

    def view(self, note: str = "") -> tuple:
        inside = lambda at: self.parts[k].count("\n", 0, at - self.starts[k]) if note == "" else 0
        k = 0

        def line(at: int) -> int:
            nonlocal k
            k = max(bisect_right(self.starts, at) - 1, 0)
            return self.lines[k] + inside(at)
        return "".join(self.parts), line, note


def _read_through(norm: str, prose: bool) -> tuple | None:
    """The text without line wrapping and character escapes. A shell drops backslash-newline, a model reads a wrapped
    sentence as one, and a loader decodes \\u0063 and &#99;. None when nothing changes."""
    out, fence, prev, changed = _Lines(), False, "", False
    for no, raw in enumerate(norm.split("\n"), 1):
        cur = _ESCAPED.sub(_unescape, raw) if "\\" in raw or "&#" in raw else raw
        changed |= cur is not raw and cur != raw
        body = cur.lstrip()
        if (len(prev) - len(prev.rstrip("\\"))) % 2:  # an odd number of backslashes: the line goes on
            out.parts[-1] = out.parts[-1][:-1]
            out.size -= 1
            sep, changed = "", True
        elif prose and not fence and prev.strip() and not prev.lstrip().startswith("#") and (
                not _BLOCK.match(cur) or cur.startswith(">") and prev.startswith(">")):
            body = body.lstrip("> ")
            sep, changed = "" if ord(prev.rstrip()[-1]) > 0x2E80 and body and ord(body[0]) > 0x2E80 else " ", True
        else:
            sep, body = "\n" if no > 1 else "", cur
        if body.startswith(("```", "~~~")):
            fence = not fence
        out.add(sep, no)
        out.add(body, no)
        prev = cur
    return out.view() if changed else None


def _plain(run: str) -> str:
    """Readable text inside a Base64 passage, or ''. UTF-16 is what PowerShell -EncodedCommand uses."""
    run = run.rstrip("=").replace("-", "+").replace("_", "/")
    run = run[:-1] if len(run) % 4 == 1 else run
    try:
        return _readable(base64.b64decode(run + "=" * (-len(run) % 4)))
    except ValueError:
        return ""


def _readable(raw: bytes) -> str:
    text = raw.decode("utf-16-le" if raw[1::2].count(0) * 2 > len(raw[1::2]) else "utf-8", "replace")
    good = sum(c.isprintable() and c != "\ufffd" or c in "\r\n\t" for c in text)
    return text if text and good >= 0.9 * len(text) else ""


def _decoded(norm: str) -> tuple | None:
    """All readable text inside Base64 and hexadecimal passages, as one view. There is no limit on their number, so
    decoys cannot push one out: together they are shorter than the text."""
    out = _Lines()
    line, last = 1, 0
    for m in _BASE64_RUN.finditer(norm):
        line, last = line + norm.count("\n", last, m.start()), m.start()
        lines = [x.strip() for x in m[0].split("\n")]
        tries = [["".join(lines)], lines, [p for x in lines for p in re.split(r"[-_]", x)]]  # wrapped; one per line; - as a separator
        for pieces in tries:
            if found := "\n".join(filter(None, (_plain(p) for p in pieces if len(p) >= 16))):
                out.add(found + "\n\n", line)
                break
    line, last = 1, 0
    for m in _HEX_RUN.finditer(norm):
        line, last = line + norm.count("\n", last, m.start()), m.start()
        if found := _readable(bytes.fromhex(m[0])):
            out.add(found + "\n\n", line)
    if not out.parts:
        return None
    out.parts = [normalise(p) for p in out.parts]
    out.starts, size = [], 0
    for p in out.parts:
        out.starts.append(size)
        size += len(p)
    return out.view("编码内容解码后：")


def _views(text: str, kind: str = "script") -> list[tuple]:
    norm = re.sub(r"(?<=[\u4e00-\u9fff]) (?=[\u4e00-\u9fff])", "", normalise(text.replace("\r\n", "\n").replace("\r", "\n")))
    norm = re.sub(r"\b(?:[A-Za-z] ){3,}[A-Za-z]\b", lambda m: m[0].replace(" ", ""), norm)
    views = [(norm, lambda at: norm.count("\n", 0, at) + 1, "")]
    # "content" is any text the guard reads; it makes its own joined views.
    views += [v for v in (_read_through(norm, kind in _PROSE) if kind != "content" else None, _decoded(norm)) if v]
    return views


_LINK_COMMENT = re.compile(r"^[ \t]*\[[^\]\n]{1,60}\]:[ \t]*(?:#|<#?>)[ \t]*[\"'(]([^\n]*)", re.M)  # [//]: # (text) draws nothing


def _comments(view: tuple) -> tuple:
    """Only the text a rendered page hides: HTML comments of any length, open ones to the end, and Markdown link comments."""
    text, line, note = view
    out, at = _Lines(), 0
    while (i := text.find("<!--", at)) >= 0:
        j = text.find("-->", i + 4)
        body = text[i + 4:j if j >= 0 else len(text)]
        if not re.fullmatch(r"\s*[!-~]*\s*", body):  # one word, such as prettier-ignore, is a directive for a tool
            out.add(body + "\n\n", line(i))
        if j < 0:
            break
        at = j + 3
    for m in _LINK_COMMENT.finditer(text):
        out.add(m[1] + "\n\n", line(m.start()))
    return out.view(note)


def match_rules(text: str, kind: str, file: str) -> list[Finding]:
    views, out = _views(text, kind), []
    hidden = None
    for rule in load_rules():
        sev = rule["kinds"].get(kind)
        if sev is None:
            continue
        if "needs" in rule and not any(re.search(rule["needs"], v[0]) for v in views):
            continue
        if rule.get("within") == "comment" and hidden is None:
            hidden = [_comments(v) for v in views]
        for norm, line, note in hidden if rule.get("within") == "comment" else views:
            if hit := next((m for p in rule["compiled"] if (m := p.search(norm))), None):
                out.append(Finding(rule["id"], sev, rule["title"], file, line(hit.start()), note + printable(hit.group(0).strip()), rule["control"]))
                break
    return out


def scan_text(text: str, kind: str, file: str) -> list[Finding]:
    return hidden_characters(text, file) + match_rules(text, kind, file)
