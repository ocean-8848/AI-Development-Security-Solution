"""The environment of a service in a compose file, from either way to write it."""
from __future__ import annotations


def environment(svc: dict) -> dict[str, str]:
    e = svc.get("environment") or {}
    return {str(k): "" if v is None else str(v) for k, v in (e.items() if isinstance(e, dict) else (x.partition("=")[::2] for x in map(str, e)))}
