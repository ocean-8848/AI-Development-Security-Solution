"""K02 The collectors on the computers: which version runs where, whether it is a file that the company made, and why a computer does not tell what it has.

A signature proves that the sender has the credential of the computer. It does not prove that the collector was not replaced: whoever is root there can read the credential and send any
version and any digest. Comparing the digest finds an old, a broken or a carelessly changed file, not somebody who wants to deceive."""
from __future__ import annotations

import re
import time
import zipfile
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, now_iso, rows, sha

SCHEMA = """CREATE TABLE IF NOT EXISTS approved_collectors(digest TEXT PRIMARY KEY, version TEXT, by TEXT, at REAL);
CREATE TABLE IF NOT EXISTS collector_state(device TEXT PRIMARY KEY, version TEXT DEFAULT '', digest TEXT DEFAULT '', unread_runs INTEGER DEFAULT 0, error TEXT DEFAULT '', error_at REAL, refused_at REAL);"""
UNREAD_RUNS = 3  # a proposal: reports one after the other in which a place was not read
KINDS = {"never": "从来没有上报", "credential": "凭证失效", "error": "采集器报错", "silent": "停止上报", "unread": "长期有位置没有读到", "unconfirmed": "采集器来源未确认"}


def approve(file: Path, by: str | None) -> dict:
    """Register the file that MDM delivers. The ones from before stay registered until remove(), so that an upgrade can take some days."""
    reviewers.require(by, "登记采集器", "admin")
    try:
        with zipfile.ZipFile(file) as z:
            m = re.search(r'^COLLECTOR_VERSION = "([\w.-]{1,40})"', z.read("endpoint_inventory/endpoint_collector.py").decode(), re.M)
    except (zipfile.BadZipFile, KeyError):
        m = None
    if not m:
        raise ValueError(f"{file} 不是 endpoint-inventory collector-package 生成的采集器")
    d = {"digest": sha(file.read_bytes()), "version": m[1]}
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO approved_collectors VALUES(?,?,?,?)", (d["digest"], d["version"], by, time.time()))
        emit("collector_approved", "shadow", by=by, **d)
    return d


def remove(digest: str, by: str | None) -> None:
    """The computers that still run it count as not confirmed from now on."""
    reviewers.require(by, "取消登记采集器", "admin")
    with db(SCHEMA) as c:
        if len(digest) < 12 or c.execute("DELETE FROM approved_collectors WHERE substr(digest,1,?)=?", (len(digest), digest)).rowcount != 1:
            raise KeyError(f"登记过的采集器 {digest[:64]}，写至少 12 位哈希")
        emit("collector_removed", "shadow", by=by, digest=digest)


def approved() -> dict[str, str]:
    with db(SCHEMA) as c:
        return {r["digest"]: r["version"] for r in c.execute("SELECT digest, version FROM approved_collectors")}


# ---------- what the service sees ----------

def reported(device: str, version: str, digest: str, unread: bool) -> None:
    """After a report was taken. `unread`: a place was not read, or not mentioned."""
    with db(SCHEMA) as c:
        c.execute("INSERT INTO collector_state(device, version, digest, unread_runs) VALUES(?,?,?,?) ON CONFLICT(device) DO UPDATE SET version=excluded.version, digest=excluded.digest, "
                  "unread_runs=CASE WHEN excluded.unread_runs THEN unread_runs+1 ELSE 0 END, error='', error_at=NULL, refused_at=NULL", (device, printable(version, 40), digest, int(unread)))


def failed(device: str, version: str, error: str) -> None:
    """The collector says itself that it could not make its report. The version and digest that are kept stay those of the last report: this message must not confirm what another collector sent."""
    with db(SCHEMA) as c:
        c.execute("INSERT INTO collector_state(device, error, error_at) VALUES(?,?,?) ON CONFLICT(device) DO UPDATE SET error=excluded.error, error_at=excluded.error_at", (device, printable(error, 60), time.time()))
        emit("collector_problem", "shadow", device=device, version=printable(version, 40), error=printable(error, 60))


def refused(device: str) -> None:
    """Somebody sent something in the name of this computer with a wrong signature. Often its credential was replaced; it can also be another sender."""
    with db(SCHEMA) as c:
        c.execute("INSERT INTO collector_state(device, refused_at) VALUES(?,?) ON CONFLICT(device) DO UPDATE SET refused_at=excluded.refused_at", (device, time.time()))


def states() -> dict[str, dict]:
    """For each computer: what its collector says, and `source`: confirmed when its digest is registered, otherwise unconfirmed. A new service has registered none, so it confirms none."""
    known = approved()
    with db(SCHEMA) as c:
        found = rows(c.execute("SELECT * FROM collector_state"))
    return {r["device"]: r | {"source": "confirmed" if r["digest"] in known else "unconfirmed", "version": known.get(r["digest"], r["version"])} for r in found}


def unconfirmed(known: dict[str, dict]) -> set[str]:
    """Computers whose last report came from a collector that nobody registered, also when the report is older than this table. What they say is kept, but it does not prove that something is not there."""
    now = states()
    return {d for d, x in known.items() if x["last"] and now.get(d, {"source": "unconfirmed"})["source"] == "unconfirmed"}


def next_step() -> str:
    """What makes a source confirmed. The reports that are here already count from then on."""
    command = "endpoint-inventory approved-collector <采集器文件> --by <管理员>"
    if not approved():
        return f"中心还没有登记采集器，所以不能确认任何上报的来源。由管理员登记 MDM 下发的那个文件：{command}"
    return f"这台设备的采集器没有登记，或已取消登记。用 MDM 换成登记过的版本，再等一次完整上报；它就是公司下发的文件时，由管理员登记：{command}"


def versions(known: dict[str, dict]) -> list[dict]:
    """How many computers run which version, for the progress of an upgrade."""
    count: dict[tuple[str, str], int] = {}
    now = states()
    for d, x in known.items():
        if x["state"] != "revoked" and x["last"]:
            s = now.get(d, {"version": "", "source": "unconfirmed"})
            key = (s["version"] or "没有写版本（1.1.0 以前）", s["source"])
            count[key] = count.get(key, 0) + 1
    return [{"version": v, "source": s, "devices": n} for (v, s), n in sorted(count.items())]


def troubles(known: dict[str, dict], runs: int = UNREAD_RUNS) -> list[dict]:
    """Why a computer does not tell what it has, one line for each reason. A refused signature explains a computer only as long as nothing valid came after it."""
    if runs < 1:
        raise ValueError("--unread-times 至少是 1")
    now, out = states(), []
    for d, x in sorted(known.items()):
        if x["state"] == "revoked" or not (x["enrolled"] or x["expected"]):
            continue
        s = now.get(d) or {"error_at": None, "refused_at": None, "unread_runs": 0, "source": "unconfirmed", "error": ""}
        kinds = []
        if s["error_at"]:
            kinds.append(("error", f"{s['error']}，{now_iso(s['error_at'])[:16]} UTC"))
        if s["refused_at"]:
            kinds.append(("credential", f"{now_iso(s['refused_at'])[:16]} UTC 收到签名不对的请求，也可能是别人冒用这个编号"))
        if x["state"] in ("never", "silent") and not kinds:
            kinds.append((x["state"], "还没有登记" if not x["enrolled"] else f"最近一次 {now_iso(x['last'])[:16]} UTC" if x["last"] else ""))
        if s["unread_runs"] >= runs:
            kinds.append(("unread", f"连续 {s['unread_runs']} 次"))
        if s["source"] == "unconfirmed" and x["last"]:
            kinds.append(("unconfirmed", ""))
        out += [{"device": d, "person": x["person"], "kind": k, "note": note} for k, note in kinds]
    return out


def as_alerts(found: list[dict]) -> list[dict]:
    """For endpoint_alerts.update(): the computers whose reports do not say everything, again and again (UC-45)."""
    return [{"rule": "UNREAD", "device": x["device"], "user": x["person"], "severity": "medium", "subject": KINDS["unread"]} for x in found if x["kind"] == "unread"]
