"""K02 Which computers may report, whose they are, which ones the company has, and who may ask."""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import secrets
import time
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from human_approval import reviewers
from inspection_runtime.local_keys import derive
from inspection_runtime.state_store import db, emit, rows, sha
from .snapshot_inventory import Label

SCHEMA = """CREATE TABLE IF NOT EXISTS inventory_devices(device TEXT PRIMARY KEY, person TEXT, generation INTEGER, enrolled REAL, revoked REAL, platform TEXT, last REAL, received REAL, digest TEXT);
CREATE TABLE IF NOT EXISTS inventory_expected(device TEXT PRIMARY KEY, person TEXT, imported REAL);
CREATE TABLE IF NOT EXISTS inventory_readers(name TEXT PRIMARY KEY, token TEXT, created REAL, expires REAL, revoked REAL);
CREATE TABLE IF NOT EXISTS inventory_reader_scopes(name TEXT PRIMARY KEY, scopes TEXT, by TEXT);"""
SCOPES = {"coverage": "覆盖率的统计", "affected": "一个组件的影响范围", "names": "回答中含人员代号、设备编号和本机账号"}
FRESH_HOURS = 48  # a proposal: two missed days


def label(text: str, what: str) -> str:
    try:
        return TypeAdapter(Label).validate_python(text)
    except ValidationError:
        raise ValueError(f"{what}只能用字母、数字、点、下划线和连字符，最多 96 个字符：{text[:40]!r}") from None


# ---------- the credential of a computer ----------

def _credential(device: str, generation: int) -> bytes:
    """Derived from the master key, so the database holds nothing that could sign a report."""
    return derive(f"endpoint-report:{device}:{generation}")


def enroll(device: str, person: str, server: str, out: Path, by: str | None) -> Path:
    """Write the configuration of the collector for one computer. A second time gives a new credential, and the old one stops working."""
    reviewers.require(by, "登记设备", "admin")
    label(device, "设备编号"), label(person, "人员代号")
    path = out / f"{device}.json"
    with db(SCHEMA) as con:
        old = con.execute("SELECT generation FROM inventory_devices WHERE device=?", (device,)).fetchone()
        generation = (old["generation"] if old else 0) + 1
        con.execute("INSERT INTO inventory_devices(device,person,generation,enrolled) VALUES(?,?,?,?) ON CONFLICT(device) DO UPDATE SET person=excluded.person, "
                    "generation=excluded.generation, enrolled=excluded.enrolled, revoked=NULL", (device, person, generation, time.time()))
        out.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.unlink(missing_ok=True)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            json.dump({"device": device, "server": server, "credential": _credential(device, generation).hex()}, f)
        emit("endpoint_enroll", "shadow", device=device, user=person, generation=generation, by=by)
    return path


def revoke(device: str, by: str | None) -> None:
    reviewers.require(by, "停用设备", "admin")
    with db(SCHEMA) as con:
        if not con.execute("UPDATE inventory_devices SET revoked=? WHERE device=? AND revoked IS NULL", (time.time(), device)).rowcount:
            raise KeyError(f"可以停用的设备 {device}")
        emit("endpoint_revoke", "shadow", device=device, by=by)


def genuine(device: str, body: bytes, signature: str) -> bool:
    """Whether this computer signed these bytes with its present credential."""
    with db(SCHEMA) as con:
        row = con.execute("SELECT generation FROM inventory_devices WHERE device=? AND revoked IS NULL", (device,)).fetchone()
    want = hmac.new(_credential(device, row["generation"] if row else 0), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want.encode(), signature.encode("utf-8", "replace")) and row is not None


def seen(device: str, collected: float, platform: str, digest: str) -> float | None:
    """Record a report and return the time of the one before it. Refuses one that is not newer: a copy of an old report would bring back what was removed."""
    with db(SCHEMA) as con:
        last = con.execute("SELECT last FROM inventory_devices WHERE device=?", (device,)).fetchone()["last"]
        if last is not None and collected <= last:
            raise ValueError("这份报告不比上一份新")
        if collected > time.time() + 300:
            raise ValueError("采集时间在将来。核对设备的时钟")
        con.execute("UPDATE inventory_devices SET last=?, received=?, platform=?, digest=? WHERE device=?", (collected, time.time(), platform, digest, device))
        return last


# ---------- what the company has ----------

def expect(text: str, by: str | None) -> int:
    """The list of all computers, as MDM exports it: CSV with the columns device and person. It replaces the list from before."""
    r = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    if not {"device", "person"} <= set(r.fieldnames or []):
        raise ValueError("CSV 需要 device 和 person 列")
    return replace({label((x["device"] or "").strip(), "设备编号"): label((x["person"] or "").strip(), "人员代号") for x in r}, by)


def replace(found: dict[str, str], by: str | None) -> int:
    reviewers.require(by, "替换设备总表", "admin")
    if not found:
        raise ValueError("清单中没有设备。空的清单会让覆盖率没有意义，所以没有替换")
    with db(SCHEMA) as con:
        con.execute("DELETE FROM inventory_expected")
        con.executemany("INSERT INTO inventory_expected VALUES(?,?,?)", [(d, p, time.time()) for d, p in found.items()])
        emit("endpoint_expected", "shadow", devices=len(found), by=by)
    return len(found)


def devices(fresh_hours: float = FRESH_HOURS, now: float | None = None) -> dict[str, dict]:
    """Every computer that MDM or the enrollment knows: person, last report, and state: fresh, silent, never or revoked."""
    now = now or time.time()
    with db(SCHEMA) as con:
        out = {r["device"]: r | {"expected": False} for r in rows(con.execute("SELECT device, person, last, revoked, platform FROM inventory_devices"))}
        for r in rows(con.execute("SELECT device, person FROM inventory_expected")):
            d = out.setdefault(r["device"], {"device": r["device"], "last": None, "revoked": None, "platform": None})
            d |= {"person": r["person"], "expected": True}  # MDM knows better who has it now
    for d in out.values():
        d["state"] = "revoked" if d["revoked"] else "never" if d["last"] is None else "fresh" if now - d["last"] <= fresh_hours * 3600 else "silent"
    return out


# ---------- who may ask ----------

def add_reader(name: str, days: int, by: str | None, scopes: tuple[str, ...]) -> str:
    """A token for reading over the network, for these questions only. It is shown once; only its hash is kept. Without `names` its answers have no person in them."""
    reviewers.require(by, "签发读取令牌", "admin")
    label(name, "名称")
    if not set(scopes) & {"coverage", "affected"} or set(scopes) - SCOPES.keys():
        raise ValueError(f"范围至少写 coverage 或 affected；要含人名时再加 names。可以写：{'、'.join(f'{k}（{v}）' for k, v in SCOPES.items())}")
    if not 1 <= days <= 366:
        raise ValueError("有效期是 1 到 366 天")
    token = "inv_" + secrets.token_urlsafe(32)
    with db(SCHEMA) as con:
        con.execute("INSERT OR REPLACE INTO inventory_readers VALUES(?,?,?,?,NULL)", (name, sha(token), time.time(), time.time() + days * 86400))
        con.execute("INSERT OR REPLACE INTO inventory_reader_scopes VALUES(?,?,?)", (name, " ".join(sorted(set(scopes))), by))
        emit("inventory_reader", "shadow", reader=name, days=days, scopes=sorted(set(scopes)), by=by)
    return token


def may_see_names(by: str | None) -> None:
    """At the command line: the same answer with the people and computers in it. Over the network a token needs the scope `names`."""
    reviewers.require(by, "查看人名和设备编号", "security", "admin")


def remove_reader(name: str, by: str | None) -> None:
    reviewers.require(by, "停用读取令牌", "admin")
    with db(SCHEMA) as con:
        if not con.execute("UPDATE inventory_readers SET revoked=? WHERE name=? AND revoked IS NULL", (time.time(), name)).rowcount:
            raise KeyError(f"读取令牌 {name}")
        emit("inventory_reader", "shadow", reader=name, days=0, by=by)


def reader(token: str) -> tuple[str, frozenset[str]] | None:
    """(the name behind a token that is valid now, what it may ask), or None. A token from before there were scopes may ask nothing: issue a new one."""
    with db(SCHEMA) as con:
        row = con.execute("SELECT name, coalesce((SELECT scopes FROM inventory_reader_scopes s WHERE s.name=r.name), '') AS scopes FROM inventory_readers r WHERE token=? AND revoked IS NULL AND expires>?",
                          (sha(token), time.time())).fetchone()
    return (row["name"], frozenset(row["scopes"].split())) if row else None
