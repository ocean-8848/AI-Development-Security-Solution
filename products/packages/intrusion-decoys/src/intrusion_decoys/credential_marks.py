"""K34 decoys: the marks of the credentials in a text. Both sides use it, also the image of the decoy, so it needs the standard library only.

A credential is known by the SHA-256 of its random part. A value that is cut in two or encrypted is not found."""
from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Iterator
from urllib.parse import unquote

LENGTHS = (32, 40)
_RUN = re.compile(r"[A-Za-z0-9]+")
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{40,}")
_HEX = re.compile(r"[0-9A-Fa-f]{64,}")


def mark(random_part: str) -> str:
    return hashlib.sha256(random_part.encode()).hexdigest()


def marks(text: str) -> set[str]:
    """The marks of everything in the text that has the length of a random part, also behind one layer of URL encoding, Base64 or hexadecimal."""
    plain = {text, unquote(text)}
    return {mark(run) for one in plain | {x for p in plain for x in _decoded(p)} for run in _RUN.findall(one) if len(run) in LENGTHS}


def _decoded(text: str) -> Iterator[str]:
    for found in _BASE64.findall(text):
        found = found.replace("-", "+").replace("_", "/")
        # "/" also separates the parts of a path, so the value may begin after one of them
        for start in [0, *(m.end() for m in re.finditer("/", found))][:9]:
            part = found[start:]
            yield base64.b64decode(part[:len(part) // 4 * 4] + _rest(part)).decode("latin-1")
    for found in _HEX.findall(text):
        yield bytes.fromhex(found[:len(found) // 2 * 2]).decode("latin-1")


def _rest(part: str) -> str:
    """The last group with its padding. One character alone is no group."""
    left = part[len(part) // 4 * 4:]
    return left + "=" * (4 - len(left)) if len(left) > 1 else ""
