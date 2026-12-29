"""The environment and the command of a container, from either way to write them."""
from __future__ import annotations


def environment(svc: dict) -> dict[str, str]:
    e = svc.get("environment") or {}
    return {str(k): "" if v is None else str(v) for k, v in (e.items() if isinstance(e, dict) else (x.partition("=")[::2] for x in map(str, e)))}


def words(*parts) -> str:
    """A command as one line. It can be text or a list."""
    return " ".join(" ".join(map(str, p)) if isinstance(p, list) else str(p) for p in parts if p)
