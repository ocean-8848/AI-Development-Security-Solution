"""K08 one text in the forms that say the same: without layout, case and lookalike characters, and decoded. Each form knows its place in the original."""
from __future__ import annotations

import base64
import html
import re
import unicodedata
from functools import lru_cache
from urllib.parse import unquote

from security_policies.text_security import normalise


@lru_cache(maxsize=65536)
def plain(c: str) -> str:
    return "".join(x for x in unicodedata.normalize("NFKD", normalise(c).lower()) if unicodedata.category(x)[0] != "M")


def fold(text: str, keep: str = "") -> tuple[str, list[int]]:
    """(folded text, position of each character in the original). keep="LN" leaves letters and digits only, "L" letters only."""
    out, at = [], []
    for i, c in enumerate(text):
        for x in plain(c):
            if not keep or unicodedata.category(x)[0] in keep:
                out.append(x)
                at.append(i)
    return "".join(out), at


def _readable(raw: bytes) -> str:
    """Decoded bytes when nearly all of them are text. An encoding that starts in the middle of a character loses a byte or two."""
    text = raw.decode("utf-8", "ignore")
    good = "".join(c for c in text if c.isprintable() or c in "\r\n\t")
    return good if len(good) >= 4 and len(good.encode("utf-8", "ignore")) >= 0.9 * len(raw) else ""


_B64 = re.compile(r"[A-Za-z0-9+/=_\-\s]{16,}")
_B64_LINES = re.compile(r"[A-Za-z0-9+/=_\-]{16,}(?:\s+[A-Za-z0-9+/=_\-]{16,})*")
_HEX = re.compile(r"(?:(?:\\x|0x|%)?[0-9a-fA-F]{2}[\s,:;-]?){12,}")


def _unbase64(run: str) -> str:
    """Text may be glued to the front, so every alignment is tried. Lines that were encoded one by one end with = each."""
    pieces = [p for p in re.split(r"=+", re.sub(r"\s", "", run).replace("-", "+").replace("_", "/")) if p]
    for skip in range(4) if pieces else ():
        raw = b""
        for n, p in enumerate(pieces):
            p = p[skip:] if n == 0 else p
            p = p[:len(p) - 1] if len(p) % 4 == 1 else p
            raw += base64.b64decode(p + "=" * (-len(p) % 4))
        if text := _readable(raw):
            return text
    return ""


def views(text: str, depth: int = 0) -> list[tuple[str, str, tuple[int, int] | None]]:
    """(how it was found, text, span in the original). The first view is the text itself, with span None."""
    out: list[tuple[str, str, tuple[int, int] | None]] = [("", text, None)]
    if depth >= 3:
        return out
    more: list[tuple[str, str, tuple[int, int]]] = []
    text_only = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), unquote(html.unescape(text)))
    text_only = re.sub(r"\\[nrt]", " ", re.sub(r"<[^<>]{0,300}>", "", text_only))
    if text_only != text:
        more.append(("escaped", text_only, (0, len(text))))
    seen = set()
    for rx in (_B64_LINES, _B64):
        for m in rx.finditer(text):
            if (found := _unbase64(m[0])) and found not in seen:
                seen.add(found)
                more.append(("base64", found, m.span()))
    for m in _HEX.finditer(text):
        digits = re.sub(r"\\x|0x|[^0-9a-fA-F]", "", m[0])
        if found := _readable(bytes.fromhex(digits[:len(digits) // 2 * 2])):
            more.append(("hex", found, m.span()))
    for via, found, span in more:
        out += [(f"{via}+{v}" if v else via, t, span) for v, t, _ in views(found, depth + 1)]
    return out


def units(s: str) -> float:
    """A Chinese character carries about as much as three Latin letters."""
    return sum(1.0 if ord(c) > 0x2E80 else 1 / 3 for c in s)
