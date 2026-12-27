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
from . import approved_standard, collector_health, device_registry
from .endpoint_collector import HOMES, fixed_sources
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
CREATE TABLE IF NOT EXISTS telemetry_batches(device TEXT, batch TEXT, at REAL, PRIMARY KEY(device, batch));
CREATE INDEX IF NOT EXISTS telemetry_component ON telemetry_inbox(component, at);"""
MAX_BODY = 16_000_000
Text = Annotated[str, Field(max_length=400)]
Digest = Annotated[str, Field(pattern=r"^([0-9a-f]{64})?$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Item(Strict):
    account: Text
    client: Annotated[str, Field(min_length=1, max_length=60)]
    kind: Literal["client", "mcp", "skill", "endpoint", "plugin", "extension", "package", "key", "credential"]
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
    state: Literal["installed", "missing", "overridden", "unreadable", "current", "changed"]  # the last two: from collectors before `installed`. approved_standard.py judges them like it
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


class Collector(Strict):
    version: Annotated[str, Field(pattern=r"^[\w.-]{1,40}$")]
    digest: Digest


class Report(Strict):
    report_version: Literal[1]
    device: Text
    collected: Text
    platform: Annotated[str, Field(max_length=20)]
    collector: Collector | None = None  # None: a collector from before 1.1.0
    accounts: Annotated[list[Account], Field(max_length=100)]


Refused = device_registry.Refused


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
        if device in device_registry.devices():
            collector_health.refused(device)
        raise Refused("设备或签名无效")


def receive(device: str, body: bytes, signature: str) -> dict:
    """Take one report. A component is removed only when the report says that its place was read; what the report leaves out is written down as not read."""
    _proved(device, body, signature)
    r = parse(body, Report)
    if r.device != device:
        raise ValueError("报告中的设备和签名的设备不同")
    try:
        at = timestamp(r.collected)
    except ValueError:
        raise ValueError("报告的格式不对：collected") from None
    total, invalid, new, gone, unread = 0, 0, [], 0, {}
    with db(SCHEMA) as con:
        device_registry.seen(device, at, r.platform, sha(body))
        con.execute("DELETE FROM inventory_sources WHERE device=?", (device,))
        for a in r.accounts:
            items, bad = [], set()
            for raw in a.items:
                try:
                    items.append(Item.model_validate(raw))
                except ValidationError:
                    invalid += 1
                    bad.add(str(raw.get("from")) if isinstance(raw, dict) else "")
            total += len(items)
            # An item that nobody can read may have been any component. When it does not say from which place it is, no place of this account was read whole
            lost = bad - a.sources.keys()
            states = {k: "failed" if lost or k in bad else s.state for k, s in a.sources.items()}
            unread[a.account] = {k: a.sources[k].reason or "有条目的格式不对" for k, x in states.items() if x == "failed"} | _missing(a, r.platform)
            fresh, left, silent = _spans(con, device, a.account, items, states, at)
            unread[a.account] |= {k: NOT_MENTIONED for k in silent}
            new += fresh
            gone += left
            if s := a.standard:
                con.execute("INSERT OR REPLACE INTO inventory_standard VALUES(?,?,?,?,?,?,?,?)", (device, a.account, printable(s.version), s.sha256, s.origin, printable(s.owner),
                            json.dumps([x.model_dump() | {"version": printable(x.version)} for x in s.places], ensure_ascii=False), at))
        gone += _accounts(con, device, r, unread, at)
        con.executemany("INSERT OR REPLACE INTO inventory_sources VALUES(?,?,?,'failed',?,?)", [(device, a, printable(k, 400), printable(why), at) for a, x in unread.items() for k, why in x.items()])
        emit("endpoint_report", "shadow", device=device, items=total, invalid=invalid, added=len(new), removed=gone, unread=sum(map(len, unread.values())), digest=sha(body))
        collector_health.reported(device, r.collector.version if r.collector else "", r.collector.digest if r.collector else "", any(unread.values()))
        _announce(device, new)
    return {"items": total, "added": len(new), "removed": gone, "invalid": invalid}


class Problem(Strict):
    """The collector could not make its report. Only the kind of the error: its text can hold a path or a name."""
    device: Text
    at: Text
    error: Annotated[str, Field(pattern=r"^\w{1,60}$")]
    collector: Collector


def receive_problem(device: str, body: bytes, signature: str) -> dict:
    _proved(device, body, signature)
    p = parse(body, Problem)
    if p.device != device:
        raise ValueError("报告中的设备和签名的设备不同")
    if abs(time.time() - timestamp(p.at)) > SENT_WITHIN:
        raise ValueError(f"发送时间和本机相差超过 {SENT_WITHIN // 60} 分钟")
    collector_health.failed(device, p.collector.version, p.error)
    return {"noted": True}


class Joining(Strict):
    device: Text
    token: Annotated[str, Field(max_length=200)]


def receive_joining(device: str, body: bytes, signature: str) -> dict:
    """The one request without a signature: this computer has no credential yet. Its token is the proof."""
    j = parse(body, Joining)
    return device_registry.join(j.device, j.token)


NOT_MENTIONED = "这次的报告没有提到"


def _missing(a: Account, platform: str) -> dict[str, str]:
    """The places that every collector looks at and that this account does not mention. Silence about a place is not the answer that nothing is there."""
    if a.sources.get("home", None) and a.sources["home"].state == "failed":
        return {}  # it says already that nothing was read
    return {k: NOT_MENTIONED for k in fixed_sources(platform, a.account == "shared") if k not in a.sources}


def _accounts(con, device: str, r: Report, unread: dict[str, dict], at: float) -> int:
    """Accounts that are not in the report. Only when the collector read the list of home directories is a missing one a removed one."""
    there = {a.account for a in r.accounts}
    if there <= {"shared"}:
        unread[""] = {"用户目录": "报告中没有任何用户目录"}
    if "shared" not in there:
        unread["shared"] = {"全机的软件包": NOT_MENTIONED}
    shared = next((a for a in r.accounts if a.account == "shared"), None)
    listed = shared and HOMES in shared.sources and shared.sources[HOMES].state == "read" and not there <= {"shared"}
    gone = 0
    for (account,) in con.execute("SELECT DISTINCT account FROM component_spans WHERE device=? AND gone IS NULL", (device,)).fetchall():
        if account in there or account == "shared":
            continue
        if listed:
            gone += con.execute("UPDATE component_spans SET gone=? WHERE device=? AND account=? AND gone IS NULL", (at, device, account)).rowcount
        else:
            unread[account] = {f"用户目录 {account}": NOT_MENTIONED}
    return gone


IDENTITY = ("client", "kind", "name", "version", "digest", "place")


def _spans(con, device: str, account: str, items: list[Item], states: dict[str, str], at: float) -> tuple[list[dict], int, set[str]]:
    """(new components, how many were removed, places of components from before that this report does not mention)."""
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
    # Removed: its own place was read to the end, or is not there any more, and the component was not found. Everything else is not known this time
    rest = [r for k, r in open_.items() if k not in seen]
    left = [r["id"] for r in rest if states.get(r["origin"]) in ("read", "absent")]
    con.executemany("UPDATE component_spans SET gone=? WHERE id=?", [(at, i) for i in left])
    return new, len(left), {r["origin"] for r in rest if r["origin"] not in states}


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
    """By `name` (the whole name, or its last part after the registry or marketplace; capitals do not matter) or by `digest` (its beginning)."""
    with db(SCHEMA) as con:
        if where == "digest":
            return rows(con.execute("SELECT * FROM component_spans WHERE substr(digest,1,?)=? ORDER BY device, first", (len(value), value)))
        n = len(value) + 1
        return rows(con.execute("SELECT * FROM component_spans WHERE name=? COLLATE NOCASE OR substr(name,-?) COLLATE NOCASE IN (?,?) ORDER BY device, first", (value, n, f":{value}", f"/{value}")))


def present(kinds: tuple[str, ...]) -> list[dict]:
    """What was on the computers at their last report."""
    with db(SCHEMA) as con:
        return [r for r in rows(con.execute("SELECT * FROM component_spans WHERE gone IS NULL ORDER BY device, client, name")) if r["kind"] in kinds]


def unreadable() -> list[dict]:
    """What is on a computer and did not say what it is: a package that the start command hides, an extension without a name, a Skill or plugin without a fingerprint."""
    with db(SCHEMA) as con:
        return rows(con.execute("SELECT device, kind, name, place, problem, digest FROM component_spans WHERE gone IS NULL AND problem<>'' ORDER BY device, place"))


def failed_sources() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    with db(SCHEMA) as con:
        for r in con.execute("SELECT device, source, reason FROM inventory_sources WHERE state='failed' ORDER BY device, source"):
            out.setdefault(r["device"], []).append(f"{r['source']}（{r['reason']}）")
    return out


def standards() -> list[dict]:
    with db(SCHEMA) as con:
        found = rows(con.execute("SELECT * FROM inventory_standard ORDER BY device, account"))
    known = approved_standard.approved()
    return [r | {"places": [p | {"state": approved_standard.state(p, known)} for p in json.loads(r["places"])]} for r in found]


# ---------- the inbox for the next stage ----------

Short = Annotated[str, Field(max_length=120, pattern=r"^[\w@:./+-]*$")]


class Event(Strict):
    """What happened, never what was said: there is no field for a prompt, an answer, a command or the output of a tool. What does not belong here is dropped and counted before it gets here."""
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
    batch: Annotated[str, Field(pattern=r"^[A-Za-z0-9-]{8,64}$")]  # a new one for each batch; the same one when the same batch is sent again
    sent: Text
    events: Annotated[list[Any], Field(min_length=1, max_length=5_000)]  # checked one by one


SENT_WITHIN = 600  # seconds between the clock of the computer and ours. A stored request cannot be used again later
EVENT_DAYS = 7  # a computer that was offline sends what is not older than this


def _event(raw: Any) -> tuple[Event | None, int]:
    """(the event with the fields that we know, how many fields were dropped). A known field with a text that does not fit, such as a command in `tool`, is dropped too."""
    if not isinstance(raw, dict):
        return None, 0
    kept = {k: v for k, v in raw.items() if k in Event.model_fields}
    dropped = len(raw) - len(kept)
    try:
        return Event.model_validate(kept), dropped
    except ValidationError as e:
        wrong = {x["loc"][0] for x in e.errors(include_input=False)}
    if wrong & {"at", "event"}:
        return None, dropped
    return Event.model_validate({k: v for k, v in kept.items() if k not in wrong}), dropped + len(wrong)


def receive_events(device: str, body: bytes, signature: str) -> dict:
    """Store a batch of events. The same batch twice is stored once, so a computer can send again after a broken connection. The answer counts what was left out; no text of it is kept or shown."""
    _proved(device, body, signature)
    try:
        whole = json.loads(body)
    except (ValueError, RecursionError):
        raise ValueError("报告的格式不对：JSON") from None
    known = {k: v for k, v in whole.items() if k in Batch.model_fields} if isinstance(whole, dict) else {}
    b, dropped = parse(json.dumps(known).encode(), Batch), len(whole) - len(known) if isinstance(whole, dict) else 0
    if b.device != device:
        raise ValueError("报告中的设备和签名的设备不同")
    now = time.time()
    try:
        sent = timestamp(b.sent)
    except ValueError:
        raise ValueError("报告的格式不对：sent") from None
    if abs(now - sent) > SENT_WITHIN:
        raise ValueError(f"发送时间和本机相差超过 {SENT_WITHIN // 60} 分钟")
    found, invalid, outside = [], 0, 0
    for raw in b.events:
        e, n = _event(raw)
        dropped += n
        try:
            at = timestamp(e.at) if e else None
        except ValueError:
            at = None
        if at is None:
            invalid += 1
        elif not now - EVENT_DAYS * 86400 <= at <= now + SENT_WITHIN:
            outside += 1
        else:
            found.append((device, b.source, e.event, e.session, e.tool, e.decision, e.component, e.digest, at, now))
    with db(SCHEMA) as con:
        con.execute("DELETE FROM telemetry_batches WHERE at<?", (now - 2 * SENT_WITHIN,))  # its time of sending would not be accepted any more
        if not con.execute("INSERT OR IGNORE INTO telemetry_batches VALUES(?,?,?)", (device, b.batch, sent)).rowcount:
            return {"events": len(b.events), "stored": 0, "repeated": True}
        before = con.total_changes
        con.executemany("INSERT OR IGNORE INTO telemetry_inbox(device,source,event,session,tool,decision,component,digest,at,received) VALUES(?,?,?,?,?,?,?,?,?,?)", found)
        stored = con.total_changes - before
    if dropped or invalid or outside:
        emit("telemetry_left_out", "shadow", device=device, fields=dropped, invalid=invalid, outside=outside)
    return {"events": len(b.events), "stored": stored, "dropped_fields": dropped, "invalid": invalid, "outside_window": outside}


def installed_time(text: str) -> str:
    """The day and time as a person reads it, or the text as it came."""
    try:
        return datetime.fromisoformat(text).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return text

