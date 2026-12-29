"""K02 the catalogue of public AI services: which service a host name belongs to."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml


@lru_cache(maxsize=1)
def catalogue() -> list[dict]:
    return yaml.safe_load((Path(__file__).parent / "resources/ai_service_catalog.yaml").read_text("utf-8"))


def service(host: str) -> dict | None:
    host = host.lower().rstrip(".")
    hits = [(len(d), s) for s in catalogue() for d in s["domains"] if host == d or host.endswith("." + d)]
    return max(hits, key=lambda h: h[0])[1] if hits else None
