"""K02 The identifiers of browser extensions: how the inventory writes one, and whether a person asks for one. The collector does not read browsers, so its silence about one is no answer."""
from __future__ import annotations

import re

from inspection_runtime.state_store import sha
from .snapshot_inventory import label

# Firefox allows two forms: a GUID in braces, and [local]@[domain], where the domain needs no dot (mozilla/gecko-dev, extensions/schemas/manifest.json, ExtensionID, read on 2026-12-27).
# Chrome and Edge have 32 letters from a to p
IDENTIFIER = re.compile(r"\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?|[a-p]{32}|[a-z0-9._-]*@[a-z0-9._-]+", re.I)
# What stands after the last @ and is a version: 1.0.16, v2, 1.x, a range, a digest. `163.com`, `corp.example` and `next` are not, so they can be the end of an identifier
VERSION = re.compile(r"(.+)@([<>=~^!*].*|v?\d+(?:\.(?:\d|[x*]$)|[-+ ]|$).*|[0-9a-f]{8,64}|unknown|unpinned|latest)")


def stored(identifier: str) -> str:
    """The name in the inventory. One of Firefox has an @, which no name can have, so it is kept as a digest: always of this form, or a search does not find it."""
    name = f"browser:{identifier.strip().strip('{}').lower()}"
    return label(name, sha(name))


def asked(ref: str) -> tuple[str, str | None] | None:
    """(stored name, version or range or None) when this can be an identifier. `name@word` can also be a component, so the caller searches for both."""
    text = ref.strip().removeprefix("extension:")
    explicit = text.startswith("browser:")
    text, version = text.removeprefix("browser:"), None
    if m := VERSION.fullmatch(text):
        text, version = m.groups()
    return (stored(text), version) if text and (explicit or IDENTIFIER.fullmatch(text)) else None
