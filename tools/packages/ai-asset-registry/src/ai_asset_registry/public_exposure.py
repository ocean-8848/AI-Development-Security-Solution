"""K01 services that an outside scan found, beside the registry: not registered, or registered as internal and public after all.

This module does not scan. It reads the JSON lines of nuclei (-jsonl) and httpx (-json). The fields come from their source: ResultEvent in pkg/output/output.go
of nuclei v3 and Result in runner/types.go of httpx v1."""
from __future__ import annotations

import ipaddress
import json
import posixpath
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from inspection_runtime.data_types import printable
from . import asset_intake

PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443}
ANSWERED = {"http", "headless", "tcp", "ssl", "websocket", "javascript"}  # nuclei types for which something answered at an address. A dns or whois result shows no service
NO_ADDRESS = {"prompt", "dataset"}  # these never answer at an address
TITLES = {"unregistered": "没有登记的公网服务", "internal": "登记为内部，但从公网能访问", "unanswered": "卡片没有回答是否公开，但从公网能访问", "not_valid": "从公网能访问，但批准现在无效",
          "other_path": "地址已登记，但这个路径没有登记", "no_endpoint": "卡片没有写地址（endpoints），不能比较", "bad_endpoint": "卡片中的地址看不懂，不能比较",
          "expected": "登记为公开，批准有效", "not_seen": "登记为公开，但扫描没有发现（可能不在扫描范围内）"}
NO_ACTION = ("expected", "not_seen")


class Unreadable(ValueError):
    """The text is ours, so it can be printed. The messages of the standard library repeat what they could not read, and that can be a password."""


def _port(value: object) -> int | None:
    """Of a field of its own. nuclei and httpx write text."""
    if value in (None, ""):
        return None
    if isinstance(value, bool) or not isinstance(value, (int, str)) or not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 0 < int(value) < 65536:
        raise Unreadable("端口无效")
    return int(value)


def address(text: object, port: object = None) -> tuple[str, int | None, str]:
    """(host, port, path) in one way of writing. Unreadable when the text is no address. `port`: for a text that has none."""
    if not isinstance(text, str) or not text.strip():
        raise Unreadable("没有地址")
    text, port = text.strip(), _port(port)
    try:
        return str(ipaddress.ip_address(text)), port, "/"  # an IPv6 address without brackets
    except ValueError:
        pass
    try:
        u = urlsplit(text if "://" in text else "//" + text)
        host, written = (u.hostname or "").rstrip("."), u.port
    except ValueError:
        raise Unreadable("主机名或端口无效") from None
    if ":" in u.netloc and "@" not in u.netloc and "@" in text:  # a password with / ? or # in it: what looks like host and port is a part of the login
        raise Unreadable("地址中的 @ 在路径里，分不清主机名和密码")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            host = ""
        if not host or not all(c.isalnum() or c in "-_." for c in host):
            raise Unreadable("不是主机名") from None
    if written == 0:
        raise Unreadable("端口无效")
    number = written or port or PORTS.get(u.scheme)
    return host, number, posixpath.normpath("/" + unquote(u.path).lstrip("/"))


def _service(d: object) -> tuple[str, int, str, str] | None:
    """(host, port, path, what was seen) of one line. None: the scanner says that nothing answered. Unreadable: a person has to look."""
    if not isinstance(d, dict):
        raise Unreadable("不是 JSON 对象")
    nuclei = "template-id" in d
    if not nuclei and not ("url" in d and "status_code" in d):
        raise Unreadable("不是 nuclei 或 httpx 的结果")
    hit = d.get("matcher-status", True) if nuclei else not d["failed"] if isinstance(d.get("failed"), bool) else None
    if not isinstance(hit, bool):
        raise Unreadable("看不出有没有命中")
    if not hit:
        return None
    if nuclei and d.get("type") not in ANSWERED:
        raise Unreadable(f"{printable(str(d.get('type')), 40)} 类型的结果不能说明有服务")
    host, port, path = address(d.get("url") or (d.get("host") if nuclei else None), d.get("port"))
    if nuclei and d.get("matched-at"):
        # A template can use a port of its own, so the place of the match is more exact. On another host it is where a redirect went, often the login page of somebody else
        try:
            at = address(d["matched-at"])
        except ValueError:
            at = ("", None, "")
        if at[0] == host:
            port, path = at[1] or port, at[2]
    if port is None:
        raise Unreadable("没有端口")
    info = d.get("info") if isinstance(d.get("info"), dict) else {}
    seen = [d["template-id"], info.get("name")] if nuclei else [d.get("title"), *(d["tech"] if isinstance(d.get("tech"), list) else [])]
    return host, port, path, " ".join(printable(x, 60) for x in seen[:6] if isinstance(x, str) and x)


def read(text: str) -> tuple[dict, list[str], int]:
    """({(host, port): {"paths": set, "seen": set}}, lines that a person has to read, how many lines say that nothing answered)."""
    services, unclear, silent = {}, [], 0
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            found = _service(json.loads(line))
        except (ValueError, TypeError, OverflowError, RecursionError) as e:
            unclear.append(f"第 {n} 行：{e if isinstance(e, Unreadable) else '不是合法的 JSON，或字段的格式不对'}")
            continue
        if found is None:
            silent += 1
            continue
        host, port, path, seen = found
        s = services.setdefault((host, port), {"paths": set(), "seen": set()})
        s["paths"].add(path), s["seen"].add(seen)
    return services, unclear, silent


def _written(host: str, port: int | None) -> str:
    return (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")


def _without_login(x: object) -> str:
    """An address that nobody could read, to be printed: without what may be a password or a token."""
    if not isinstance(x, str):
        return "（不是文字）"
    scheme, host, rest = re.match(r"([\w+.-]+://)?([^:]*)(:?)", re.split(r"[?#]", x.rpartition("@")[2])[0]).groups()
    return (scheme or "") + host + (":…" if rest else "")  # after a colon there can be a password, also without an @


def _covers(path: str, below: str) -> bool:
    return path == "/" or below == path or below.startswith(path + "/")


def _exposure(card: dict) -> str:
    """What the card says, also without the reason that the grade wants: here the claim itself is compared."""
    if asset_intake.answer(card, "exposure")[0] == "yes":
        return "public"
    return "internal" if card.get("exposure") in ("internal", "partner") or card.get("public") is False else ""


def compare(services: dict, assets: list[dict]) -> dict[str, list[dict]]:
    """Each asset has `valid`: whether its approval counts today."""
    out, known, seen = {k: [] for k in TITLES}, [], set()
    for a in assets:
        value = a["card"].get("endpoints")
        if value in (None, "", []):
            if a["type"] not in NO_ADDRESS and a["state"] not in ("retired", "rejected"):
                out["no_endpoint"].append({"asset": a["id"], "name": a["name"]})
            continue
        for x in value if isinstance(value, list) else [value]:
            try:
                known.append((*address(x), a))
            except ValueError:
                out["bad_endpoint"].append({"asset": a["id"], "name": a["name"], "address": _without_login(x)})
    for (host, port), s in sorted(services.items()):
        row = {"address": _written(host, port), "paths": sorted(s["paths"]), "seen": sorted(filter(None, s["seen"]))}
        here = [(path, a) for h, p, path, a in known if h == host and (p == port or p is None and port in (80, 443))]
        if not here:
            out["unregistered"].append({**row, "same_host": sorted({a["id"] for h, _, _, a in known if h == host})})
            continue
        if left := [x for x in row["paths"] if not any(_covers(path, x) for path, _ in here)]:
            out["other_path"].append({**row, "paths": left, "same_host": sorted({a["id"] for _, a in here})})
        for a in {a["id"]: a for path, a in here if any(_covers(path, x) for x in row["paths"])}.values():
            seen.add(a["id"])
            said = _exposure(a["card"])
            kind = {"internal": "internal", "": "unanswered"}.get(said) or ("expected" if a["valid"] else "not_valid")
            out[kind].append({**row, "asset": a["id"], "name": a["name"]})
    unread = {x["asset"] for x in out["bad_endpoint"]}
    for a in {a["id"]: a for *_, a in known}.values():
        if a["id"] not in seen | unread and a["state"] not in ("retired", "rejected") and _exposure(a["card"]) == "public":
            out["not_seen"].append({"asset": a["id"], "name": a["name"]})
    return out


def _line(x: dict) -> str:
    parts = [x.get("asset", ""), printable(x.get("name", ""), 100), printable(x.get("address", ""), 300), printable(" ".join(p for p in x.get("paths", []) if p != "/"), 200), "；".join(x.get("seen", [])[:5]),
             f"同一主机上登记了 {'、'.join(x['same_host'])}" if x.get("same_host") else ""]
    return "  " + "  ".join(filter(None, parts))


def arguments(p) -> None:
    p.add_argument("results", type=Path, help="nuclei -jsonl 或 httpx -json 的输出文件。本命令不扫描")

    def run(a) -> int:
        services, unclear, silent = read(a.results.read_text("utf-8-sig", "replace"))
        if not services and not silent:
            raise asset_intake.AssetError(f"{a.results} 中没有能比较的结果。需要 JSON Lines：nuclei 用 -jsonl，httpx 用 -json。空的结果不能证明没有公网服务")
        found = compare(services, [{**r, "valid": asset_intake.validity(r["id"]).ok} for r in asset_intake.listing()])
        for kind, title in TITLES.items():
            if found[kind]:
                print(f"{title}：{len(found[kind])} 个", *map(_line, found[kind]), sep="\n")
        if unclear:
            print(f"不能判断的行：{len(unclear)} 行，请人查看", *(f"  {x}" for x in unclear), sep="\n")
        print(f"扫描结果中有 {len(services)} 个公网服务，{silent} 行没有命中。只比较了扫描过的地址，不能证明其他地址没有公网服务")
        return int(not services or bool(unclear) or any(v for k, v in found.items() if k not in NO_ACTION))
    p.set_defaults(fn=run)
