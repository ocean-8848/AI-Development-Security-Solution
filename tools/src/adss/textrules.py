"""Text engine: normalisation, invisible characters, YAML rules. Used by scanner and guardrail."""
from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from pathlib import Path

import yaml

from .models import Finding, Severity, printable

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


@lru_cache(maxsize=1)
def load_rules() -> list[dict]:
    raw = yaml.safe_load((Path(__file__).parent / "rules.yaml").read_text("utf-8"))
    for r in raw:
        r["compiled"] = [re.compile(p, re.I | re.M) for p in r["patterns"]]
        r["kinds"] = {k: Severity[v.upper()] for k, v in r["kinds"].items()}
    return raw


def match_rules(text: str, kind: str, file: str) -> list[Finding]:
    norm, out = normalise(text), []
    for rule in load_rules():
        sev = rule["kinds"].get(kind)
        if sev is None:
            continue
        hit = next((m for p in rule["compiled"] if (m := p.search(norm))), None)
        if hit:
            out.append(Finding(rule["id"], sev, rule["title"], file, norm.count("\n", 0, hit.start()) + 1,
                               printable(hit.group(0).strip()), rule["control"]))
    return out


def scan_text(text: str, kind: str, file: str) -> list[Finding]:
    return hidden_characters(text, file) + match_rules(text, kind, file)
