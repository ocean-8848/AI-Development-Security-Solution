"""K11 says which entries are the same key at the provider, and whether a text holds the value of a key. It stores nothing."""
from __future__ import annotations

import hmac
import re
from collections import defaultdict
from collections.abc import Container, Iterable

from security_policies.secret_detection import IGNORE, scan_lines

NUMBER = re.compile(r"(?:proj_[^/]*/)?((?:key|apikey)_[A-Za-z0-9_-]{3,100})")
UNSURE = "（未核对）"  # after a number that was kept while nobody could see whether the value changed. The doubt goes with the number wherever it is stored
LONGEST = 200  # of a text that is searched: every part of it is compared


def number(upstream: str | None) -> str:
    """The number at the provider when it stands for one key only: OpenAI's, also written without the project, and Anthropic's. "" for anything else: a label
    such as `KEY 1` names a slot, exists in every account, and gets a new key again and again. Then only the value tells."""
    m = NUMBER.fullmatch((upstream or "").strip().removesuffix(UNSURE))
    return m[1] if m else ""


def marks(upstream: str | None, fp: str | None) -> set[str]:
    """What a key is known by. One common mark is enough for the same key: often only one was registered."""
    return {x for x in (number(upstream), fp) if x}


def unsure(upstream: str) -> str:
    return upstream.strip().removesuffix(UNSURE) + UNSURE


def connected(start: set[str], known: Iterable[tuple[str, str]]) -> set[str]:
    """All marks of the same keys: one entry may have only the number, another only the value, and a third both. `known`: (number, fingerprint).
    A number that stands at two values, or that is in doubt, is wrong somewhere: it does not make another value the same key."""
    out, rest, size, values = set(start), list(known), -1, defaultdict(set)
    for up, fp in rest:
        values[number(up)] |= {fp} - {""} | ({UNSURE, ""} if up.endswith(UNSURE) else set())
    while len(out) != size:
        size = len(out)
        for up, fp in rest:
            if fp in out or number(up) in out and len(values[number(up)]) < 2:
                out |= marks(up, fp)
    return out


def contradictions(upstream: str, fp: str, known: Iterable[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    """One key has one value and one number. The entries that say something else about this number or this value, or that do not know the value."""
    n = number(upstream)
    return [x for x in known if marks(*x[1:]) & marks(upstream, fp) and (x[2] != fp or number(x[1]) not in ("", n))] if n else []


def holds_a_value(text: str, key: bytes, stored: Container[str]) -> bool:
    """`stored`: fingerprints made with `key`. The marker for source code that silences the scanner does not count here: it is itself a reason to refuse."""
    if len(text) > LONGEST or IGNORE.search(text) or scan_lines(text, ""):
        return True
    word = [c.isascii() and c.isalnum() for c in text] + [False]  # the last one stands for both ends of the text
    for i in range(len(text)):
        for j in range(i + 1, len(text) + 1):
            # A short value inside a longer word is a coincidence, a long one is not.
            if (j - i >= 8 or not word[i - 1] and not word[j]) and hmac.digest(key, text[i:j].encode(), "sha256").hex() in stored:
                return True
    return False
