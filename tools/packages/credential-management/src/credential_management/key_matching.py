"""K11 says whether two entries are the same key at the provider, and whether a text holds the value of a key. It stores nothing."""
from __future__ import annotations

import hmac
import re
from collections.abc import Container

from security_policies.secret_detection import IGNORE, scan_lines

LONGEST = 200  # of a text that is searched: every part of it is compared


def same_key(a: tuple[str, str], b: tuple[str, str]) -> bool:
    """Each is (number at the provider, fingerprint of the value). One of them is enough: often only one was registered. OpenAI's number may stand there without the project."""
    number = lambda x: re.sub(r"^proj_[^/]*/(?=key_)", "", (x or "").strip())
    return bool(number(a[0]) and number(a[0]) == number(b[0]) or a[1] and a[1] == b[1])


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
