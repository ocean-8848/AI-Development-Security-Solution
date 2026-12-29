"""K06 and K29: does a model id name one fixed snapshot."""
from __future__ import annotations

import re

PINNED = re.compile(r"(?:19|20)\d\d-?[01]\d-?[0-3]\d|[-@]\d{3,4}(?:-v\d+(?::\d+)?)?$|@sha256:[0-9a-f]{64}$|@\d{8}$")
FLOATING = re.compile(r"(?:^|[/:\-])(?:latest|default|auto|preview|stable)$|\*")


def pinned(model_id: str) -> bool:
    """A model id names one snapshot when it carries a date, a numbered release (-002, @001) or a digest. "gpt-4o" and "llama3:8b" do not:
    the provider can point them at another model at any time (MDL-12)."""
    return not FLOATING.search(model_id) and bool(PINNED.search(model_id))
