"""K34 decoys: asks a decoy from the outside, the same way as a visitor. The answer says that somebody listens; collect sees in `last_probe` that the decoy also counted it."""
from __future__ import annotations

import http.client
import urllib.error
import urllib.request
from pathlib import Path

from .decoy_bundle import Site, load, probe_path

SECONDS, MOST = 20, 4096


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def probe(site: Site) -> str:
    """Why this was not the answer of the decoy, or ""."""
    url = site.url + probe_path(site.name)
    try:
        with urllib.request.build_opener(_Stay).open(url, timeout=SECONDS) as r:
            return f"回答是 {r.status}，应该是 404"
    except urllib.error.HTTPError as e:
        with e:
            if e.code == 404 and e.read(MOST) == site.look["not_found"].encode():
                return ""
            return f"回答是 {e.code}，不是诱饵的内容"
    except (OSError, http.client.HTTPException) as e:
        return f"没有连上（{type(e).__name__}）"


def arguments(p) -> None:
    p.add_argument("config", type=Path)
    p.set_defaults(fn=run)


def run(a) -> int:
    site = load(a.config)
    why = probe(site)
    print(f"{site.name}：{why or '收到诱饵的回答'}")
    return int(bool(why))
