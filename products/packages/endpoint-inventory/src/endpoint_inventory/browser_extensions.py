"""K02 The identifiers of browser extensions, and how the inventory writes one. The collector does not read browsers, so its silence about one is no answer."""
from __future__ import annotations

import re

from inspection_runtime.state_store import sha
from .snapshot_inventory import label

# Chrome and Edge have 32 letters from a to p. Firefox allows two forms: a GUID in braces, and [local]@[domain], where the domain needs no dot
# (mozilla/gecko-dev, toolkit/components/extensions/schemas/manifest.json, ExtensionID, read on 2026-12-27)
CERTAIN = re.compile(r"\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?|[a-p]{32}", re.I)  # nothing else looks like this
WITH_AT = re.compile(r"[a-z0-9._-]*@[a-z0-9._-]+", re.I)  # can also be a component and its version


def stored(identifier: str) -> str:
    """The name in the inventory. One of Firefox has an @, which no name can have, so it is kept as a digest: always of this form, or a search does not find it."""
    name = f"browser:{identifier.strip().strip('{}').lower()}"
    return label(name, sha(name))


def is_one(kind: str, name: str) -> bool:
    """Whether an item that Fleet has seen can be an extension of a browser. One that is kept as a digest does not say so, and counts as one."""
    return kind == "extension" and name.startswith(("browser:", "unnamed-"))


def readings(text: str) -> dict[str, str | None]:
    """{stored name: version or range or None} for each way to read this text as an identifier."""
    name, _, version = text.rpartition("@")
    found = {stored(name): version} if version and (CERTAIN.fullmatch(name) or WITH_AT.fullmatch(name)) else {}
    return found | ({stored(text): None} if CERTAIN.fullmatch(text) or WITH_AT.fullmatch(text) else {})
