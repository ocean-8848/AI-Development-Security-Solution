"""K02 shadow AI discovery: proxy, DNS and egress logs against a catalogue and against the inventory (K01)."""
from __future__ import annotations

import csv
import io
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

from inspection_runtime.state_store import Audit
from inspection_runtime.tool_links import MissingTool
from security_policies.service_catalog import catalogue, service
from .client_catalog import LOCAL_MARKERS
from .other_tools import assets

_AI_WORD = re.compile(r"(?:^|[.-])(?:ai|gpt|llm|chatbot|copilot|agent)(?:[.-]|$)|\.ai$")


def approved_assets() -> list[dict]:
    """Without the inventory (K01) nothing is approved. unchecked() tells the person."""
    try:
        return [a for a in assets().listing() if assets().approved(a["id"])]
    except MissingTool:
        return []


def unchecked() -> str:
    try:
        assets()
        return ""
    except MissingTool as e:
        return f"没有核对批准记录，全部按未批准处理。{e}"


def sanctioned() -> set[str]:
    """Domains of approved SaaS, model and development tool assets."""
    return {d.lower() for a in approved_assets() for d in a["card"].get("domains", [])}


# ---------- parsers: each yields (user, host, bytes up) ----------

def _squid(text: str):
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 8 and re.match(r"\d+\.\d+$", f[0]):
            url = f[6]
            host = url.rsplit(":", 1)[0] if f[5] == "CONNECT" else urlsplit(url).hostname
            yield (f[7] if f[7] != "-" else f[2]), host or "", int(f[4]) if f[4].isdigit() else 0


def _dnsmasq(text: str):
    for m in re.finditer(r"query\[(?:A|AAAA|HTTPS)\] (\S+) from (\S+)", text):
        yield m[2], m[1], 0


_FIELDS = {"user": ("user", "username", "cs-username", "src", "client", "c-ip"), "host": ("host", "domain", "cs-host", "dest_host", "url"),
           "up": ("bytes_up", "cs-bytes", "upload", "bytes_out", "sent")}


def _csv(text: str):
    r = csv.DictReader(io.StringIO(text))
    names = {(n or "").lower(): n for n in r.fieldnames or []}
    col = {k: next((names[a] for a in al if a in names), None) for k, al in _FIELDS.items()}
    if not col["user"] or not col["host"]:
        raise ValueError("CSV 需要用户列和域名列")
    for row in r:
        h = row[col["host"]] or ""
        up = row.get(col["up"] or "", "") or "0"
        yield row[col["user"]], (urlsplit(h).hostname or "") if "//" in h else h.split("/")[0].split(":")[0], int(up) if up.isdigit() else 0


def egress_records(_: str = ""):
    for e in Audit().read():
        if e.get("event") == "egress":
            yield e.get("user") or e.get("agent") or "?", e["host"], e.get("bytes_up", 0)


def parse(text: str) -> list[tuple[str, str, int]]:
    head = text[:2000]
    if "query[" in head:
        return list(_dnsmasq(text))
    if re.match(r"\s*\d+\.\d+\s+\d+\s", head):
        return list(_squid(text))
    return list(_csv(text))


def known_domains(path: Path | None) -> list[str]:
    """The company's own list of domains that need no look: one on each line, # starts a comment."""
    return [] if path is None else [d.lower() for line in path.read_text("utf-8").splitlines() if (d := line.split("#")[0].strip())]


def report(events, known=()) -> dict:
    ok = sanctioned() | set(known)
    allowed = lambda h: any(h == d or h.endswith("." + d) for d in ok)
    apps: dict[str, dict] = {}
    unknown: dict[str, set] = defaultdict(set)
    unlisted: dict[str, dict] = {}
    seen = 0
    for user, host, up in events:
        host = host.lower().rstrip(".")
        seen += 1
        s = service(host)
        if not s:
            if host and not allowed(host):
                x = unlisted.setdefault(host, {"host": host, "bytes_up": 0, "requests": 0, "users": set()})
                x["bytes_up"] += up
                x["requests"] += 1
                x["users"].add(user)
                if _AI_WORD.search(host):
                    unknown[host].add(user)
            continue
        a = apps.setdefault(s["app"], {"app": s["app"], "category": s["category"], "risk": s["risk"], "approved": True, "users": set(), "requests": 0,
                                       "bytes_up": 0, "hosts": set()})
        a["approved"] &= allowed(host)
        a["users"].add(user)
        a["hosts"].add(host)
        a["requests"] += 1
        a["bytes_up"] += up
    out = sorted(apps.values(), key=lambda a: (a["approved"], -a["risk"], -a["bytes_up"]))
    for a in out:
        a["users"], a["hosts"] = sorted(a["users"]), sorted(a["hosts"])
    return {"events": seen, "apps": out, "unknown": {h: sorted(u) for h, u in sorted(unknown.items())},
            "unlisted": [x | {"users": sorted(x["users"])} for x in sorted(unlisted.values(), key=lambda x: (-x["bytes_up"], -x["requests"], x["host"]))]}


def blocklist() -> list[str]:
    """Catalogue domains that no approved asset covers."""
    ok = sanctioned()
    return sorted(d for s in catalogue() for d in s["domains"] if not any(d == o or d.endswith("." + o) for o in ok))


# ---------- tools on this computer ----------


def local_tools(home: Path) -> list[dict]:
    """Looks only at whether a configuration folder exists. It opens no file."""
    devtools = {a["name"].lower() for a in approved_assets() if a["type"] == "devtool"}
    return [{"tool": t, "path": str(home / p), "approved": t.lower() in devtools} for t, ps in LOCAL_MARKERS.items() for p in ps if (home / p).exists()]
