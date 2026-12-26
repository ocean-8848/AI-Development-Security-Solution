"""K02 The identifiers of browser extensions: how the inventory writes one, and whether a person asks for one. The collector does not read browsers, so its silence about one is no answer."""
from __future__ import annotations

import re

from inspection_runtime.state_store import sha
from .snapshot_inventory import label

# Firefox allows two forms: a GUID in braces, and [local]@[domain], where the domain needs no dot (mozilla/gecko-dev, extensions/schemas/manifest.json, ExtensionID, read on 2026-12-27).
# Chrome and Edge have 32 letters from a to p
IDENTIFIER = re.compile(r"\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?|[a-p]{32}|[a-z0-9._-]*@[a-z0-9._-]+", re.I)
# What stands after the @ and is read as a version: 1.0.16, v2, 1.x, 1.0.0-beta.2. Its author chooses an identifier, so whatever else could be a domain (7-zip.org, deadbeef, 1.0.0-a.example) is read as one
VERSION = re.compile(r"v?\d+(?:\.\d+)*(?:\.[x*])?(?:-(?:alpha|beta|rc|next|canary|preview|dev)(?:[.-]?\d+)*)?", re.I)
EDITOR = re.compile(r"[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9._-]*", re.I)  # publisher.name, the only form of an extension of an editor
PREFIX = re.compile(r"\s*((?:(?:extension|browser):\s*)*)(.*?)\s*", re.I | re.S)


def stored(identifier: str) -> str:
    """The name in the inventory. One of Firefox has an @, which no name can have, so it is kept as a digest: always of this form, or a search does not find it."""
    name = f"browser:{identifier.strip().strip('{}').lower()}"
    return label(name, sha(name))


def asked(ref: str) -> tuple[dict[str, str | None], bool, str]:
    """({stored name: version or range or None} for each way to read this as an identifier, whether the silence about it is no answer, "browser", "extension" or "" as the person wrote it).
    `name@word` can also be a component, so the caller searches for both. Nothing in the first and True: the person means an extension, and this is no identifier."""
    prefix, text = PREFIX.fullmatch(ref).groups()
    said = "browser" if "browser" in prefix.lower() else "extension" if prefix else ""
    name, _, version = text.rpartition("@")
    readings = {stored(name): version} if version and IDENTIFIER.fullmatch(name) else {}
    silent = bool(readings) or said == "browser" or said == "extension" and not EDITOR.fullmatch(name or text)
    if IDENTIFIER.fullmatch(text):
        readings[stored(text)] = None
        silent |= not VERSION.fullmatch(version)
    return readings, silent, said
