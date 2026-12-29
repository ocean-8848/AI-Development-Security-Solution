"""K02 All computers of the company, read from the API of the MDM product. Jamf Pro is implemented; another product exports a CSV (device_registry.expect).

Written after the public reference of Jamf Pro 11.35 (POST /api/v1/oauth/token, GET /api/v4/computers-inventory) and tested with a simulated server only.
Older versions have other paths, so both can be set. The API client needs the privilege "Read Computers" and nothing else."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from urllib.parse import urlencode

from .endpoint_collector import NoRedirect, usable

TOKEN_PATH, INVENTORY_PATH = "/api/v1/oauth/token", "/api/v4/computers-inventory"
PAGE, PAGES, LIMIT = 100, 1000, 50_000_000


def _call(url: str, data: bytes | None, headers: dict) -> dict:
    try:
        with urllib.request.build_opener(NoRedirect).open(urllib.request.Request(url, data, headers), timeout=60) as r:
            raw = r.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("回答过大")
        out = json.loads(raw)
    except urllib.error.HTTPError as e:  # the body can repeat what was sent, so it is not shown
        raise RuntimeError(f"MDM 返回 HTTP {e.code}。核对地址、API 路径和 API 客户端的权限（Read Computers）") from None
    except (OSError, ValueError) as e:
        raise RuntimeError(f"没有从 MDM 读到设备清单：{type(e).__name__}") from None
    if not isinstance(out, dict):
        raise RuntimeError("MDM 的回答不是预期的格式")
    return out


def jamf(server: str, client_id: str, client_secret: str, token_path: str = TOKEN_PATH, inventory_path: str = INVENTORY_PATH) -> tuple[dict[str, str], list[str]]:
    """Serial number → person for every managed computer, and what was left out. An incomplete list is refused: it would make the coverage look better than it is."""
    base = usable(server)
    form = urlencode({"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret}).encode()
    token = _call(base + token_path, form, {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}).get("access_token")
    if not isinstance(token, str) or not token:
        raise RuntimeError("MDM 没有返回 access_token")
    found, total = {}, None
    for page in range(PAGES):
        q = urlencode([("section", "GENERAL"), ("section", "HARDWARE"), ("section", "USER_AND_LOCATION"), ("page", page), ("page-size", PAGE)])
        d = _call(f"{base}{inventory_path}?{q}", None, {"Authorization": f"Bearer {token}", "Accept": "application/json"})
        total, rows = d.get("totalCount"), d.get("results")
        if type(total) is not int or not isinstance(rows, list) or not all(isinstance(r, dict) and r.get("id") for r in rows):
            raise RuntimeError("MDM 的回答中没有 totalCount、results 或 id。核对 API 的版本")
        found |= {str(r["id"]): r for r in rows}
        if not rows or len(found) >= total:
            break
    if len(found) != total:
        raise RuntimeError(f"MDM 说有 {total} 台设备，只读到 {len(found)} 台。清单不完整，没有使用")
    out, notes, unmanaged, nameless, nobody = {}, [], 0, 0, 0
    for r in found.values():
        part = lambda k: r.get(k) if isinstance(r.get(k), dict) else {}
        if (part("general").get("remoteManagement") or {}).get("managed") is False:
            unmanaged += 1
            continue
        serial = str(part("hardware").get("serialNumber") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", serial):
            nameless += 1
            continue
        person = str(part("userAndLocation").get("username") or "").split("@")[0].strip()  # some companies keep the address of the mailbox here
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", person):
            person, nobody = "unassigned", nobody + 1
        out[serial] = person
    for n, text in ((unmanaged, "台不受管理，没有计入"), (nameless, "台没有可用的序列号，没有计入，覆盖率偏高"), (nobody, "台没有使用者，写为 unassigned")):
        if n:
            notes.append(f"{n} {text}")
    return out, notes
