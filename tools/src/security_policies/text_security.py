"""Text engine: normalisation, invisible characters, YAML rules, and comparison of names and hosts."""
from __future__ import annotations

import base64
import re
import unicodedata
from functools import lru_cache
from pathlib import Path

import yaml

from inspection_runtime.data_types import Finding, Severity, printable
from inspection_runtime.state_store import sha

_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E, 0x00AD}
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
_LATIN_LOOKALIKE = str.maketrans("аеорсухіјѕԁԛԝАВЕКМНОРСТХІЈЅ", "aeopcyxijsdqwABEKMHOPCTXIJS")


def _is_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _emoji_joiner(text: str, i: int) -> bool:
    """ZWJ between two symbols builds an emoji and hides nothing."""
    def symbol(j: int) -> bool:
        return 0 <= j < len(text) and (unicodedata.category(text[j]) in ("So", "Sk") or text[j] == "️")
    return text[i] == "‍" and symbol(i - 1) and symbol(i + 1)


def normalise(text: str) -> str:
    """Undo cheap evasion. Keeps newlines, so line numbers stay correct."""
    kept = "".join(c for c in text if ord(c) not in _ZERO_WIDTH and ord(c) not in _BIDI and not _is_tag(ord(c)))
    return unicodedata.normalize("NFKC", kept).translate(_LATIN_LOOKALIKE)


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
    tags, bidi, zero = [], [], []
    for i, c in enumerate(text):
        cp = ord(c)
        if _is_tag(cp):
            # England/Scotland/Wales flags are the only legitimate use: black flag + tags.
            start = i
            while start > 0 and _is_tag(ord(text[start - 1])):
                start -= 1
            if not (start > 0 and text[start - 1] == "\U0001F3F4" and i - start < 7):
                tags.append(i)
        elif cp in _BIDI:
            bidi.append(i)
        elif cp in _ZERO_WIDTH and not (cp == 0xFEFF and i == 0) and not _emoji_joiner(text, i):
            zero.append(i)
    out = []
    line = lambda i: text.count("\n", 0, i) + 1
    if tags:
        decoded = "".join(chr(ord(text[i]) - 0xE0000) for i in tags if 0x20 <= ord(text[i]) - 0xE0000 < 0x7F)
        out.append(Finding("U001", Severity.CRITICAL, "Unicode Tag 隐藏文字", file, line(tags[0]),
                           printable(f"解码内容：{decoded}"), "DEV-05"))
    if bidi:
        out.append(Finding("U002", Severity.HIGH, "双向控制字符", file, line(bidi[0]), f"{len(bidi)} 处", "DEV-05"))
    if zero:
        out.append(Finding("U003", Severity.MEDIUM, "零宽或不可见字符", file, line(zero[0]), f"{len(zero)} 处", "DEV-05"))
    return out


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


def _views(text: str) -> list[tuple[str, int, str]]:
    """(text, first line, note): the text with letter spacing closed, and Base64 passages that hold readable text."""
    norm = re.sub(r"(?<=[\u4e00-\u9fff]) (?=[\u4e00-\u9fff])", "", normalise(text))
    norm = re.sub(r"\b(?:[A-Za-z] ){3,}[A-Za-z]\b", lambda m: m[0].replace(" ", ""), norm)
    out = [(norm, 1, "")]
    for m in list(re.finditer(r"[A-Za-z0-9+/]{24,20000}={0,2}", norm))[:50]:
        try:
            plain = base64.b64decode(m[0] + "=" * (-len(m[0]) % 4), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if plain.replace("\n", "").replace("\t", "").isprintable():
            out.append((normalise(plain), norm.count("\n", 0, m.start()) + 1, "Base64 解码后："))
    return out


def match_rules(text: str, kind: str, file: str) -> list[Finding]:
    views, out = _views(text), []
    for rule in load_rules():
        sev = rule["kinds"].get(kind)
        if sev is None:
            continue
        for norm, first, note in views:
            if hit := next((m for p in rule["compiled"] if (m := p.search(norm))), None):
                line = first + (0 if note else norm.count("\n", 0, hit.start()))
                out.append(Finding(rule["id"], sev, rule["title"], file, line, note + printable(hit.group(0).strip()), rule["control"]))
                break
    return out


def scan_text(text: str, kind: str, file: str) -> list[Finding]:
    return hidden_characters(text, file) + match_rules(text, kind, file)
