"""K07 data levels in a session: which level a result has, and which values of it come back word for word in a later call. Keeps nothing itself."""
from __future__ import annotations

import hmac
import re
import unicodedata

from security_policies.redaction import redact_sensitive
from security_policies.text_security import normalise
from security_policies.tool_call_policy import ToolPolicy

MARK_CHARS, MARK_VALUES = 100_000, 100_000  # literal repeats only inform, so their cost is capped. The data level has no cap
PASSAGE, WINDOW = 18, 8                     # characters of running text in one mark; one of every WINDOW marks is kept
_TOKEN = re.compile(r"[a-z0-9][a-z0-9._%+@-]{4,}[a-z0-9]")
_DATE = re.compile(r"(?:19|20)\d\d-?[01]\d-?[0-3]\d(?:t[\d.z+-]*)?")


def leaves(x) -> list[str]:
    """Every name and value as text."""
    if isinstance(x, dict):
        return [s for k, v in x.items() for s in (str(k), *leaves(v))]
    if isinstance(x, (list, tuple)):
        return [s for v in x for s in leaves(v)]
    return [] if x is None or isinstance(x, bool) else [str(x)]


def _passages(text: str, key: bytes) -> set[bytes]:
    """Layout, case and punctuation do not matter. Any copy of PASSAGE + WINDOW - 1 characters or more shares a mark."""
    s = "".join(c for c in text if unicodedata.category(c)[0] in "LN")
    if len(s) < PASSAGE:
        return set()
    hashes = [hmac.digest(key, s[i:i + PASSAGE].encode(), "sha256") for i in range(len(s) - PASSAGE + 1)]
    return {min(hashes[i:i + WINDOW]) for i in range(max(1, len(hashes) - WINDOW + 1))}


def marks(x, key: bytes) -> tuple[set[bytes], int]:
    """Keyed hashes of what identifies a value: numbers, IDs and addresses of 6 characters or more, and passages of running text.

    Also what is left of the budget of characters. Nothing left: the rest was not looked at.
    """
    out, left = set(), MARK_CHARS
    for s in dict.fromkeys(leaves(x)):
        s = s[:left].encode("utf-8", "replace").decode()  # a lone surrogate cannot be hashed
        left -= len(s)
        t = normalise(s).lower()
        for view in {t, re.sub(r"(?<=\d)[ -](?=\d)", "", t)}:  # 138 0013 8000 is 13800138000
            out |= {hmac.digest(key, w.encode(), "sha256") for w in _TOKEN.findall(view) if ("@" in w or re.search(r"\d", w)) and not _DATE.fullmatch(w)}
        out |= _passages(t, key)
        if left <= 0:
            break
    return out, left


def found(tp: ToolPolicy | None, result, hits: list[dict]) -> tuple[str, list[str]]:
    """The data level that the guardrail recognises in a result, and by what. The result is already cleaned of L4: `hits` tell of that.

    Two exceptions keep normal work possible. A public page of an outside source stays public with a phone number on it. An e-mail
    address says who wrote a record, and is in nearly every internal one: alone it does not overrule the level that the owner wrote.
    """
    if tp and tp.result_level == "L1" and tp.result_trust >= "T3":
        return "L1", []
    seen = [h for h in hits if h.get("level")] + redact_sensitive(normalise("\n".join(leaves(result))), "L3")[1]
    if tp and tp.result_level:
        seen = [h for h in seen if h["name"] != "email"]
    level = max((h["level"] for h in seen), default="L1")
    return level, sorted({h["name"] for h in seen if h["level"] == level})
