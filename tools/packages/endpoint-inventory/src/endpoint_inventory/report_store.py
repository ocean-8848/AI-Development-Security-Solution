"""K02 Reports from computers, kept as spans: from when to when each component was on which computer. What was removed stays findable.

It also holds the inbox for events of agents and Hooks (telemetry). They are received and stored here; the questions across them come in the next stage."""
from __future__ import annotations

import json
import time
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, rows, sha, timestamp
from inspection_runtime.tool_links import MissingTool
from . import device_registry
from .other_tools import components

SCHEMA = """CREATE TABLE IF NOT EXISTS component_spans(id INTEGER PRIMARY KEY, device TEXT, account TEXT, client TEXT, kind TEXT, name TEXT, version TEXT, digest TEXT, place TEXT, scope TEXT, source TEXT,
 config TEXT, origin TEXT, installed TEXT, installed_basis TEXT, modified TEXT, problem TEXT, first REAL, last REAL, gone REAL);
CREATE INDEX IF NOT EXISTS component_spans_name ON component_spans(name);
CREATE INDEX IF NOT EXISTS component_spans_digest ON component_spans(digest);
CREATE INDEX IF NOT EXISTS component_spans_device ON component_spans(device, account);
CREATE TABLE IF NOT EXISTS inventory_sources(device TEXT, account TEXT, source TEXT, state TEXT, reason TEXT, at REAL, PRIMARY KEY(device, account, source));
CREATE TABLE IF NOT EXISTS inventory_standard(device TEXT, account TEXT, version TEXT, sha256 TEXT, origin TEXT, owner TEXT, places TEXT, at REAL, PRIMARY KEY(device, account));
CREATE TABLE IF NOT EXISTS telemetry_inbox(id INTEGER PRIMARY KEY, device TEXT, source TEXT, event TEXT, session TEXT, tool TEXT, decision TEXT, component TEXT, digest TEXT, at REAL, received REAL,
 UNIQUE(device, source, event, session, tool, component, digest, at));
CREATE INDEX IF NOT EXISTS telemetry_component ON telemetry_inbox(component, at);"""
MAX_BODY = 16_000_000
Text = Annotated[str, Field(max_length=400)]
Digest = Annotated[str, Field(pattern=r"^([0-9a-f]{64})?$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Item(Strict):
    account: Text
    client: Annotated[str, Field(min_length=1, max_length=60)]
    kind: Literal["client", "mcp", "skill", "endpoint", "plugin", "extension", "package", "key"]
    name: Annotated[str, Field(min_length=1, max_length=200)]
    version: Annotated[str, Field(max_length=100)]
    digest: Digest
    config: Digest
    scope: Text
    place: Text
    source: Text
    installed: Text
    installed_basis: Literal["record", "file"]
    modified: Text
    problem: Text
    origin: Annotated[Text, Field(alias="from")]


class Source(Strict):
    state: Literal["read", "absent", "failed"]
    reason: Text


class Place(Strict):
    client: Literal["claude", "hook", "codex"]
    state: Literal["current", "missing", "changed", "overridden", "unreadable"]
    version: Text
    digest: Digest


class Standard(Strict):
    """The same names as in the result of `development-review coding-standard check --host --format json`."""
    version: Text
    sha256: Digest
    origin: Literal["managed", "example"]
    owner: Text
    places: Annotated[list[Place], Field(max_length=3)]


class Account(Strict):
    account: Annotated[str, Field(pattern=r"^[a-z0-9]{1,40}$")]
    items: Annotated[list[Any], Field(max_length=50_000)]  # checked one by one
    sources: Annotated[dict[Text, Source], Field(max_length=20_000)]
    standard: Standard | None  # None: no home directory, or it was not read


class Report(Strict):
    report_version: Literal[1]
    device: Text
    collected: Text
    platform: Annotated[str, Field(max_length=20)]
    accounts: Annotated[list[Account], Field(max_length=100)]


class Refused(ValueError):
    """The caller did not prove who it is. It learns nothing more than that."""


def parse(raw: bytes, model):
    try:
        return model.model_validate(json.loads(raw))
    except (ValidationError, ValueError, RecursionError) as e:
        where = ".".join(str(x) for x in e.errors(include_input=False)[0]["loc"][:3]) if isinstance(e, ValidationError) else "JSON"
        raise ValueError(f"报告的格式不对：{printable(where, 80)}") from None


def _proved(device: str, body: bytes, signature: str) -> None:
    if len(body) > MAX_BODY:
        raise ValueError("报告过大")
    if not device_registry.genuine(device, body, signature):
        emit("endpoint_refused", "shadow", device=printable(device, 96))
        raise Refused("设备或签名无效")


def receive(device: str, body: bytes, signature: str) -> dict:
    """Take one report. All of it or nothing: a half would make components look removed."""
    _proved(device, body, signature)
    r = parse(body, Report)
    if r.device != device:
        raise ValueError("报告中的设备和签名的设备不同")
    try:
        at = timestamp(r.collected)
    except ValueError:
        raise ValueError("报告的格式不对：collected") from None
    total, invalid, new, gone = 0, 0, [], 0
    with db(SCHEMA) as con:
        device_registry.seen(device, at, r.platform, sha(body))
        for a in r.accounts:
            items, bad = [], set()
            for raw in a.items:
                try:
                    items.append(Item.model_validate(raw))
                except ValidationError:
                    invalid += 1
                    bad.add(str(raw.get("from")) if isinstance(raw, dict) else "")
            total += len(items)
            states = {k: s.state if k not in bad else "failed" for k, s in a.sources.items()}
            fresh, left = _spans(con, device, a.account, items, states, at)
            new += fresh
            gone += left
            con.execute("DELETE FROM inventory_sources WHERE device=? AND account=?", (device, a.account))
            con.executemany("INSERT INTO inventory_sources VALUES(?,?,?,?,?,?)", [(device, a.account, printable(k, 400), states[k], printable(s.reason), at) for k, s in a.sources.items() if states[k] == "failed"])
            if s := a.standard:
                con.execute("INSERT OR REPLACE INTO inventory_standard VALUES(?,?,?,?,?,?,?,?)", (device, a.account, printable(s.version), s.sha256, s.origin, printable(s.owner),
                            json.dumps([x.model_dump() | {"version": printable(x.version)} for x in s.places], ensure_ascii=False), at))
        emit("endpoint_report", "shadow", device=device, items=total, invalid=invalid, added=len(new), removed=gone, digest=sha(body))
        _announce(device, new)
    return {"items": total, "added": len(new), "removed": gone, "invalid": invalid}


IDENTITY = ("client", "kind", "name", "version", "digest", "place")


def _spans(con, device: str, account: str, items: list[Item], states: dict[str, str], at: float) -> tuple[list[dict], int]:
    open_ = {tuple(r[k] for k in IDENTITY): r for r in rows(con.execute("SELECT * FROM component_spans WHERE device=? AND account=? AND gone IS NULL", (device, account)))}
    seen, new = set(), []
    for x in items:
        d = {k: printable(v, 400) if isinstance(v, str) else v for k, v in x.model_dump().items()}
        key = tuple(d[k] for k in IDENTITY)
        if key in seen:
            continue
        seen.add(key)
        if old := open_.get(key):
            con.execute("UPDATE component_spans SET last=?, config=?, origin=?, modified=?, problem=?, source=? WHERE id=?", (at, d["config"], d["origin"], d["modified"], d["problem"], d["source"], old["id"]))
        else:
            new.append(d)
            con.execute("INSERT INTO component_spans(device,account,client,kind,name,version,digest,place,scope,source,config,origin,installed,installed_basis,modified,problem,first,last) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (device, account, *(d[k] for k in ("client", "kind", "name", "version", "digest", "place", "scope", "source", "config", "origin", "installed", "installed_basis", "modified", "problem")), at, at))
    whole = "failed" not in states.values()
    # Removed: its place was read and it was not there. A place that is not in the report any more counts too, when nothing in the report failed.
    left = [r["id"] for k, r in open_.items() if k not in seen and (states.get(r["origin"]) in ("read", "absent") or (r["origin"] not in states and whole))]
    con.executemany("UPDATE component_spans SET gone=? WHERE id=?", [(at, i) for i in left])
    return new, len(left)


def _announce(device: str, new: list[dict]) -> None:
    """A component that K03 has refused, on a computer where it was not before: one event, and K16 makes the alert (UC-33)."""
    try:
        verdict = components().package_verdict
    except MissingTool:
        return
    person = device_registry.devices()[device]["person"]
    for name, version, client, kind in sorted({(d["name"], d["version"], d["client"], d["kind"]) for d in new if d["name"].startswith(("npm:", "pypi:", "brew:"))}):
        eco, _, package = name.partition(":")
        if verdict(eco, package, version)["state"] == "reject":
            emit("endpoint_risk", "shadow", device=device, user=person, client=client, asset=f"{kind}:{name}@{version}", severity="high", rules=["REFUSED-PACKAGE"], controls=["SCM-03"])


# ---------- reading ----------

def spans(where: str, value: str) -> list[dict]:
    """By `name` (the whole name, or its last part after the registry or marketplace) or by `digest` (its beginning)."""
    with db(SCHEMA) as con:
        if where == "digest":
            return rows(con.execute("SELECT * FROM component_spans WHERE substr(digest,1,?)=? ORDER BY device, first", (len(value), value)))
        n = len(value) + 1
        return rows(con.execute("SELECT * FROM component_spans WHERE name=? OR substr(name,-?) IN (?,?) ORDER BY device, first", (value, n, f":{value}", f"/{value}")))


def present(kinds: tuple[str, ...]) -> list[dict]:
    """What was on the computers at their last report."""
    with db(SCHEMA) as con:
        return [r for r in rows(con.execute("SELECT * FROM component_spans WHERE gone IS NULL ORDER BY device, client, name")) if r["kind"] in kinds]


def failed_sources() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    with db(SCHEMA) as con:
        for r in con.execute("SELECT device, source, reason FROM inventory_sources WHERE state='failed' ORDER BY device, source"):
            out.setdefault(r["device"], []).append(f"{r['source']}（{r['reason']}）")
    return out


def standards() -> list[dict]:
    with db(SCHEMA) as con:
        return [r | {"places": json.loads(r["places"])} for r in rows(con.execute("SELECT * FROM inventory_standard ORDER BY device, account"))]


# ---------- the inbox for the next stage ----------

Short = Annotated[str, Field(max_length=120, pattern=r"^[\w@:./+-]*$")]


class Event(Strict):
    """What happened, never what was said: there is no field for a prompt, an answer or a command, and an unknown field is refused."""
    at: Text
    event: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.]{1,60}$")]
    session: Short = ""
    tool: Short = ""
    decision: Literal["", "allow", "ask", "deny"] = ""
    component: Short = ""  # the same key as in the inventory, such as mcp:npm:postmark-mcp@1.0.16
    digest: Digest = ""  # of the arguments, when two events have to be compared


class Batch(Strict):
    device: Text
    source: Literal["claude-code", "codex", "hook", "other"]
    events: Annotated[list[Event], Field(min_length=1, max_length=5_000)]


def receive_events(device: str, body: bytes, signature: str) -> dict:
    """Store a batch of events. The same batch twice is stored once, so a computer can send again after a broken connection."""
    _proved(device, body, signature)
    b = parse(body, Batch)
    if b.device != device:
        raise ValueError("报告中的设备和签名的设备不同")
    try:
        found = [(device, b.source, e.event, e.session, e.tool, e.decision, e.component, e.digest, timestamp(e.at), time.time()) for e in b.events]
    except ValueError:
        raise ValueError("报告的格式不对：at") from None
    with db(SCHEMA) as con:
        before = con.total_changes
        con.executemany("INSERT OR IGNORE INTO telemetry_inbox(device,source,event,session,tool,decision,component,digest,at,received) VALUES(?,?,?,?,?,?,?,?,?,?)", found)
        return {"events": len(found), "stored": con.total_changes - before}


def installed_time(text: str) -> str:
    """The day and time as a person reads it, or the text as it came."""
    try:
        return datetime.fromisoformat(text).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return text

