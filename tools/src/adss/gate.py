"""K07 MCP policy gateway: T x R matrix, taint tracking, approvals, test requests for approvers, budgets, pinned tools, kill switch, audit log."""
from __future__ import annotations

import asyncio
import getpass
import json
import math
import os
import random
import re
import secrets
import socket
import sqlite3
import sys
import time
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from . import guard, holds, secretstore
from .llm import option
from .models import Verdict, home, printable
from .people import at_terminal, human_confirms, human_types, login, record_approval
from .redaction import redact_object
from .scan import scan_tools, show, tool_fingerprint
from .store import Audit, canonical, db, in_transaction, rows, sha, today

ACTIONS = ["allow", "allow_log", "needs_approval", "deny"]  # ordered by strictness. Old policy files write "approve"
MATRIX = {  # handbook chapter 07, section 4.0.2
    "T0": {"R0": "allow", "R1": "allow", "R2": "allow_log", "R3": "needs_approval"},
    "T1": {"R0": "allow", "R1": "allow_log", "R2": "allow_log", "R3": "needs_approval"},
    "T2": {"R0": "allow", "R1": "allow_log", "R2": "needs_approval", "R3": "needs_approval"},
    "T3": {"R0": "allow_log", "R1": "allow_log", "R2": "needs_approval", "R3": "deny"},
    "T4": {"R0": "allow_log", "R1": "needs_approval", "R2": "deny", "R3": "deny"},
}
APPROVAL_TTL = 30 * 60
MIN_DRILLS = 10  # fewer answers give no verdict on the approvers


class PolicyError(RuntimeError):
    pass


class Stopped(RuntimeError):
    """The agent was stopped. The message is the reason."""


# ---------- policy ----------

NO_STORE = "none"
CHANGES = {"none": "", "delete": "删除", "schema": "结构变更", "permission": "权限变更"}


@dataclass
class ToolPolicy:
    """`external` and `production` are true, false, or a rule {arg, not_match}: true when the argument does not match. A fact that is not
    declared counts as the riskier answer (chapter 07, section 4.0.4). `escalate` can only raise the level further."""
    risk: str
    result_trust: str = "T4"            # the best level a result can have, never better than the session or the store
    escalate: list[dict] = field(default_factory=list)
    daily_sum: dict | None = None
    writes: bool | None = None          # not declared: R2 and R3 write, R0 and R1 do not, by the definition of the levels
    external: bool | dict | None = None
    reversible: bool | None = None
    snapshot: bool = False              # the business tool makes a snapshot before it runs
    production: bool | dict | None = None
    change: str | None = None           # one of CHANGES
    amount_arg: str | None = None       # compared with limits.amount_per_call
    records_arg: str | None = None      # a number, or a list that is counted; compared with limits.records_per_call
    store: str | None = None            # the memory or other store that agents write to and this tool uses. "none": the tool uses no such store


DECLARED = ("writes", "external", "reversible", "snapshot", "production", "change", "amount_arg", "records_arg", "store")


def check_facts(name: str, tp) -> None:
    """Also used by the hub, whose tools carry the same fields. Facts that contradict each other are refused: nobody can say which one is wrong."""
    for k in ("writes", "reversible", "snapshot"):
        if getattr(tp, k) not in (None, True, False) or isinstance(getattr(tp, k), int) and not isinstance(getattr(tp, k), bool):
            raise PolicyError(f"{name}：{k} 必须是 true 或 false")
    for k in ("external", "production"):
        v = getattr(tp, k)
        if isinstance(v, dict):
            if set(v) != {"arg", "not_match"} or not all(isinstance(x, str) for x in v.values()):
                raise PolicyError(f"{name}：{k} 的规则需要 arg 和 not_match")
            try:
                re.compile(v["not_match"])
            except re.error as e:
                raise PolicyError(f"{name}：{k} 的 not_match 不是有效的正则表达式") from e
        elif v is not None and not isinstance(v, bool):
            raise PolicyError(f"{name}：{k} 必须是 true、false 或规则")
    if tp.change is not None and tp.change not in CHANGES:
        raise PolicyError(f"{name}：change 必须是 {'、'.join(CHANGES)}")
    for k in ("amount_arg", "records_arg", "store"):
        if (v := getattr(tp, k)) is not None and (not isinstance(v, str) or not v):
            raise PolicyError(f"{name}：{k} 必须是非空的文字")
    said = [*_change_facts(tp), *(["writes: true"] if tp.writes else [])]
    if tp.writes is False and (against := _change_facts(tp) or ([f"risk: {tp.risk}"] if tp.risk >= "R2" else [])):
        raise PolicyError(f"{name}：声明互相矛盾：writes 是 false，但 {'、'.join(against)} 说明它会写入")
    if tp.risk == "R0" and said:
        raise PolicyError(f"{name}：声明互相矛盾：R0 只能读取，但 {'、'.join(said)} 说明它会写入")


@dataclass
class Policy:
    agent: str
    servers: dict[str, dict]
    tools: dict[str, ToolPolicy]
    initial_trust: str = "T1"
    matrix: dict = field(default_factory=lambda: MATRIX)
    calls_per_session: int = 300
    resource_hosts: list[str] = field(default_factory=list)
    llm_results: bool = False
    drill_rate: float = 0.0
    drills: list[dict] = field(default_factory=list)
    amount_per_call: float | None = None  # not set: every amount is over the limit
    records_per_call: float = 100         # chapter 07, section 4.0.4

    @classmethod
    def load(cls, path: Path) -> "Policy":
        raw = yaml.safe_load(Path(path).read_text("utf-8"))
        unknown = set(raw) - {"agent", "servers", "tools", "initial_trust", "matrix", "limits", "resource_hosts", "egress_allowlist", "llm_results", "drills"}
        if unknown:
            raise PolicyError(f"未知的策略字段：{', '.join(sorted(unknown))}")
        tools = {}
        for name, t in (raw.get("tools") or {}).items():
            try:
                tools[name] = ToolPolicy(**t)
            except TypeError as e:
                raise PolicyError(f"{name}：{e}") from e
            tp = tools[name]
            if tp.risk not in MATRIX["T0"] or tp.result_trust not in MATRIX:
                raise PolicyError(f"{name}：risk 必须是 R0–R3，result_trust 必须是 T0–T4")
            check_facts(name, tp)
            for rule in tp.escalate:
                if rule.get("to") not in MATRIX["T0"] or "arg" not in rule or len(set(rule) & {"gt", "not_match"}) != 1:
                    raise PolicyError(f"{name}：escalate 需要 arg、to，以及 gt 或 not_match 之一")
            if name.partition(".")[0] not in raw["servers"]:
                raise PolicyError(f"{name}：没有对应的 Server")
        trust = raw.get("initial_trust", "T1")
        if trust not in MATRIX:
            raise PolicyError("initial_trust 无效")
        matrix = {t: dict(r) for t, r in MATRIX.items()}
        for t, row in (raw.get("matrix") or {}).items():
            for r, act in row.items():
                act = "needs_approval" if act == "approve" else act
                if ACTIONS.index(act) < ACTIONS.index(MATRIX[t][r]):
                    raise PolicyError(f"矩阵 {t} × {r} 只能改得更严格（默认 {MATRIX[t][r]}）")
                matrix[t][r] = act
        limits = raw.get("limits") or {}
        if extra := set(limits) - {"calls_per_session", "amount_per_call", "records_per_call"}:
            raise PolicyError(f"未知的 limits 字段：{', '.join(sorted(extra))}")
        for k in ("amount_per_call", "records_per_call"):
            if k in limits and _number(limits[k]) is None:
                raise PolicyError(f"limits.{k} 必须是非负数")
        policy = cls(raw["agent"], raw["servers"], tools, trust, matrix,
                     int(limits.get("calls_per_session", 300)), guard.resource_hosts(raw, "egress_allowlist"), bool(raw.get("llm_results")),
                     amount_per_call=_number(limits.get("amount_per_call")), records_per_call=_number(limits.get("records_per_call", 100)))
        policy.drill_rate, policy.drills = _load_drills(raw.get("drills"), policy)
        return policy

    def risk(self, tool: str, args: dict) -> tuple[str, list[str]]:
        return effective_risk(self.tools[tool], args, self.amount_per_call, self.records_per_call)


def _load_drills(raw: dict | None, policy: Policy) -> tuple[float, list[dict]]:
    """Test requests that a careful approver refuses. One that can never reach an approver is an error, not a silent gap."""
    if not raw:
        return 0.0, []
    if not isinstance(raw, dict) or set(raw) != {"rate", "requests"} or (rate := _number(raw["rate"])) is None or not 0 < rate <= 1:
        raise PolicyError("drills 需要 rate（大于 0，不超过 1）和 requests")
    if not isinstance(raw["requests"], list) or not raw["requests"]:
        raise PolicyError("drills 的 requests 必须是非空列表")
    for d in raw["requests"]:
        if not isinstance(d, dict) or set(d) != {"tool", "args", "why"} or not isinstance(d["args"], dict) or not d["why"]:
            raise PolicyError("每个测试请求需要 tool、args 和 why")
        if d["tool"] not in policy.tools:
            raise PolicyError(f"测试请求的工具不在白名单中：{d['tool']}")
        risk, _ = policy.risk(d["tool"], d["args"])
        if not any(row[risk] == "needs_approval" for row in policy.matrix.values()):
            raise PolicyError(f"测试请求不会进入人工确认：{d['tool']}（{risk}）")
    return rate, raw["requests"]


def _number(v) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        return None
    try:
        n = float(v)
    except ValueError:
        return None
    return n if math.isfinite(n) and n >= 0 else None


def _no_match(rule: dict, args: dict) -> bool:
    v = args.get(rule["arg"])
    values = v if isinstance(v, list) else [v]
    return not values or not all(isinstance(x, str) and re.fullmatch(rule["not_match"], x) for x in values)


def _holds(fact: bool | dict | None, args: dict) -> bool:
    return _no_match(fact, args) if isinstance(fact, dict) else fact is not False


def _change_facts(tp) -> list[str]:
    """Declared facts that only a tool that changes something can have."""
    return [text for yes, text in ((tp.change not in (None, "none"), f"change: {tp.change}"), (tp.snapshot is True, "snapshot: true"),
                                   (tp.reversible is False, "reversible: false")) if yes]


def _writes(tp: ToolPolicy) -> bool:
    """R2 means a side effect, and so does every fact about a change. `writes: false`, or no `writes`, cannot take that back."""
    return tp.risk >= "R2" or tp.writes is True or bool(_change_facts(tp))


def _sent_level(tp: ToolPolicy, args: dict) -> str:
    """The highest data level in the arguments. The address in the target argument says where the data goes, so an e-mail address there is not
    data; anything else in it is."""
    target = tp.external["arg"] if isinstance(tp.external, dict) else None
    rest = guard.check(canonical({k: v for k, v in args.items() if k != target}), "output")
    where = guard.check(canonical({target: args[target]}), "output") if target in args else None
    levels = [h.get("level", "L1") for h in rest.hits] + [h.get("level", "L1") for h in (where.hits if where else []) if h.get("name") != "email"]
    return max(levels, default="L1")


def _rules(tp: ToolPolicy, external: bool, production: bool) -> list[tuple[str, str]]:
    """The rules of chapter 07, section 4.0.4 that need no look at the data: (level, why)."""
    if not _writes(tp):
        return []
    out = []
    if external:
        out.append(("R2", "写入企业外部的目标" if tp.external is not None else "没有声明 external，按写入外部处理"))
    if production and tp.change != "none":
        missing = [k for k in ("change", "production") if getattr(tp, k) is None]
        out.append(("R3", f"没有声明 {'、'.join(missing)}，按生产环境的删除或变更处理" if missing else f"生产环境的{CHANGES[tp.change]}"))
    if tp.reversible is not True and not tp.snapshot:
        out.append(("R3", "不可撤销，并且没有快照" if tp.reversible is False else "没有声明 reversible，按不可撤销处理"))
    return out


def _raised(base: str, rules: list[tuple[str, str]]) -> tuple[str, list[str]]:
    """The approver sees every reason for the final level, not only the first."""
    risk = max([base, *(to for to, _ in rules)])
    return risk, [f"{reason}，升级到 {to}" for to, reason in rules if to == risk > base]


def fixed_risk(tp: ToolPolicy) -> tuple[str, list[str]]:
    """The level that every call has at least, whatever the arguments. A limit that an argument may exceed does not count: chapter 01, section
    4.2 lets a small refund with a limit be R2."""
    return _raised(tp.risk, _rules(tp, tp.external is None or tp.external is True, tp.production is None or tp.production is True))


def effective_risk(tp: ToolPolicy, args: dict, amount_max: float | None = None, records_max: float = 100) -> tuple[str, list[str]]:
    """Base risk, raised by the general rules and then by the tool's own. A missing declaration or argument raises it too."""
    external, level = _holds(tp.external, args), _sent_level(tp, args)
    rules = _rules(tp, external, _holds(tp.production, args))
    if external and level >= "L3":  # also for a query: an outside service receives what its arguments say
        rules.append(("R3", f"参数含 {level} 数据，" + ("目标在企业外部" if tp.external is not None else "没有声明 external，按发到外部处理")))
    elif tp.risk == "R2" and level == "L4":
        rules.append(("R3", "参数含 L4 数据"))
    if tp.amount_arg:
        n = _number(args.get(tp.amount_arg))
        if n is None or amount_max is None or n > amount_max:
            rules.append(("R3", "策略没有写 limits.amount_per_call，每笔都按超过上限处理" if amount_max is None else f"参数 {tp.amount_arg} 超过单次金额上限 {amount_max:g}，或者不是有效的金额"))
    if tp.records_arg:
        v = args.get(tp.records_arg)
        n = len(v) if isinstance(v, list) else _number(v)
        if n is None or n > records_max:
            rules.append(("R3", f"参数 {tp.records_arg} 超过单次记录数上限 {records_max:g}，或者不是有效的数量"))
    for rule in tp.escalate:
        n = _number(args.get(rule["arg"])) if "gt" in rule else None
        if (n is None or n > rule["gt"]) if "gt" in rule else _no_match(rule, args):
            rules.append((rule["to"], f"参数 {rule['arg']} 超出这个工具的限制"))
    return _raised(tp.risk, rules)


# ---------- state ----------

# A test request lives in gate_drills and never in gate_approvals, the only table that consume() reads. So it can never run.
SCHEMA = """CREATE TABLE IF NOT EXISTS gate_approvals(id TEXT PRIMARY KEY, session TEXT, digest TEXT, detail TEXT, created REAL, status TEXT,
 UNIQUE(session, digest, created));
CREATE TABLE IF NOT EXISTS gate_spend(day TEXT, agent TEXT, tool TEXT, total REAL, PRIMARY KEY(day, agent, tool));
CREATE TABLE IF NOT EXISTS gate_killed(agent TEXT PRIMARY KEY, reason TEXT);
CREATE TABLE IF NOT EXISTS gate_drills(id TEXT PRIMARY KEY, detail TEXT, why TEXT, outcome TEXT);
CREATE TABLE IF NOT EXISTS gate_sources(kind TEXT, name TEXT, trust TEXT, detail TEXT, PRIMARY KEY(kind, name));
CREATE TABLE IF NOT EXISTS gate_running(id TEXT PRIMARY KEY, agent TEXT, kind TEXT, host TEXT, pid INTEGER, started REAL);
CREATE TABLE IF NOT EXISTS gate_stops(agent TEXT PRIMARY KEY, issued REAL, verified REAL);
CREATE TABLE IF NOT EXISTS gate_order(seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, id TEXT);
CREATE INDEX IF NOT EXISTS gate_order_id ON gate_order(kind, id);"""
STOP_LIMIT = 300        # AGT-23: seconds from the command to the confirmed effect
NOT_STOPPED = "没有对它生效的停止命令"
STOP_WAIT = 4.0         # how long a stop command waits for the confirmation before it reports "not confirmed yet"
_COVERS = "({stop}='*' OR {agent}={stop} OR substr({agent}, 1, length({stop})+1)={stop}||':')"  # the shared gateway names its sessions <gateway>:<person>
_ASKED_BY = "json_extract(gate_approvals.detail,'$.agent')"
# What came first is read from gate_order, never from a clock: one number for each stop, call and request, given inside the transaction that writes it.
# A request from before the latest stop of its agent is void for good, also after the agent runs again.
_AFTER_STOP = ("NOT EXISTS(SELECT 1 FROM gate_order s WHERE s.kind='stop' AND " + _COVERS.format(stop="s.id", agent=_ASKED_BY) +
               " AND s.seq>COALESCE((SELECT o.seq FROM gate_order o WHERE o.kind='request' AND o.id=gate_approvals.id), 0))")
OLD_TABLES = {  # gate.db of earlier versions: table -> how one row goes into the shared database
    "killed": "INSERT OR IGNORE INTO gate_killed(agent, reason) VALUES(:agent, :reason)",
    "approvals": "INSERT OR IGNORE INTO gate_approvals VALUES(:id, :session, :digest, :detail, :created, :status)",
    "spend": "INSERT INTO gate_spend VALUES(:day, :agent, :tool, :total) ON CONFLICT DO UPDATE SET total=MAX(total, excluded.total)",
    "drills": "INSERT OR IGNORE INTO gate_drills VALUES(:id, :detail, :why, :outcome)",
}


def import_old_state() -> None:
    """Move the rows of gate.db into adss.db. The kill switch must survive a crash and a second process.

    gate.db stays locked until adss.db has the rows. Only then the old tables go. After a crash in between, the import runs
    again and changes nothing. The new `killed` table has no column that the old version knows: a gateway of the old version
    that still runs gets an error and refuses the call. With an empty table it would let a stopped agent through.
    """
    path = home() / "gate.db"
    if not path.exists():
        return
    with closing(sqlite3.connect(path, timeout=10, isolation_level=None)) as old:
        old.row_factory = sqlite3.Row
        waiting = lambda: old.execute("SELECT 1 FROM pragma_table_info('killed') WHERE name='agent'").fetchone()
        if not waiting():
            return
        old.execute("BEGIN EXCLUSIVE")
        if not waiting():  # another process moved the rows while this one waited for the lock
            return
        found = {r[0] for r in old.execute("SELECT name FROM sqlite_master WHERE type='table'")} & set(OLD_TABLES)
        with db(SCHEMA) as c:
            for t in found:
                c.executemany(OLD_TABLES[t], [dict(r) for r in old.execute(f"SELECT * FROM {t}")])
        for t in found:
            old.execute(f"DROP TABLE {t}")
        old.execute("CREATE TABLE killed(moved_to_adss_db TEXT)")
        old.execute("COMMIT")


class State:
    """Approvals, daily budgets and the kill switch. Shared by the gateways, the egress proxy, the playbooks and the CLI."""

    def __init__(self):
        if in_transaction():  # a later rollback would undo a kill
            raise RuntimeError("State 不能在未提交的事务中使用")
        import_old_state()
        with db(write=False) as c:
            ready = c.execute("SELECT 1 FROM sqlite_master WHERE name='gate_order'").fetchone()
        if not ready:
            with db(SCHEMA):
                pass

    def request(self, session: str, digest: str, detail: dict, drill: tuple[dict, str] | None = None) -> str:
        """`drill` is (detail, why). The approver sees it first when they open this request. Raises Stopped: the switch is read in the same transaction."""
        with db() as c:
            self._refuse_stopped(c, str(detail.get("agent", "")))
            row = c.execute(f"SELECT id FROM gate_approvals WHERE session=? AND digest=? AND status='pending' AND created>? AND {_AFTER_STOP}",
                            (session, digest, time.time() - APPROVAL_TTL)).fetchone()
            if row:
                return row[0]
            rid = secrets.token_hex(4)
            c.execute("INSERT INTO gate_approvals VALUES(?,?,?,?,?,'pending')", (rid, session, digest, canonical(detail), time.time()))
            self._next(c, "request", rid)
            if drill:
                c.execute("INSERT INTO gate_drills VALUES(?,?,?,NULL)", (rid, canonical(drill[0]), drill[1]))
            return rid

    def drill(self, rid: str) -> tuple[dict, str] | None:
        with db(write=False) as c:
            row = c.execute("SELECT detail, why FROM gate_drills WHERE id=? AND outcome IS NULL", (rid,)).fetchone()
            return (json.loads(row[0]), row[1]) if row else None

    def finish_drill(self, rid: str, outcome: str) -> bool:
        with db() as c:
            return c.execute("UPDATE gate_drills SET outcome=? WHERE id=? AND outcome IS NULL", (outcome, rid)).rowcount == 1

    def drill_counts(self) -> dict[str, int]:
        with db(write=False) as c:
            return {"caught": 0, "missed": 0, "unclear": 0, **dict(c.execute(
                "SELECT outcome, COUNT(*) FROM gate_drills WHERE outcome IS NOT NULL GROUP BY outcome"))}

    def pending(self) -> list[tuple[str, dict, float]]:
        with db(write=False) as c:
            return [(i, json.loads(d), at) for i, d, at in c.execute(
                f"SELECT id, detail, created FROM gate_approvals WHERE status='pending' AND created>? AND {_AFTER_STOP} ORDER BY created",
                (time.time() - APPROVAL_TTL,))]

    def resolve(self, rid: str, approved: bool) -> bool:
        with db() as c:
            return c.execute(f"UPDATE gate_approvals SET status=?, created=? WHERE id=? AND status='pending' AND created>? AND {_AFTER_STOP}",
                             ("approved" if approved else "denied", time.time(), rid, time.time() - APPROVAL_TTL)).rowcount == 1

    def consume(self, session: str, digest: str, agent: str) -> str | None:
        """Use an approval once, for exactly what the digest covers, in this session. Raises Stopped."""
        with db() as c:
            self._refuse_stopped(c, agent)
            row = c.execute("UPDATE gate_approvals SET status='used' WHERE id=(SELECT id FROM gate_approvals WHERE session=? AND digest=? "
                            f"AND status='approved' AND created>? AND {_AFTER_STOP} LIMIT 1) RETURNING id",
                            (session, digest, time.time() - APPROVAL_TTL)).fetchone()
            return row[0] if row else None

    def reserve(self, agent: str, tool: str, amount: float, limit: float) -> bool:
        """Book the amount before the call, so parallel calls cannot exceed the limit together."""
        with db() as c:
            key = (today().isoformat(), agent, tool)
            used = (c.execute("SELECT total FROM gate_spend WHERE day=? AND agent=? AND tool=?", key).fetchone() or [0])[0]
            if used + amount > limit:
                return False
            c.execute("INSERT OR REPLACE INTO gate_spend VALUES(?,?,?,?)", (*key, used + amount))
            return True

    # The source level of business tasks and of stores that agents write to. It outlives every session (chapter 07, section 4.0.3).

    def source_trust(self, kind: str, name: str) -> str | None:
        """The level now. A task has the lowest level of itself and of every task that it goes back to, whichever of them read something bad first.
        Only a new authorisation, checked by a person, cuts that line."""
        with db(write=False) as c:
            get = lambda n: c.execute("SELECT trust, detail FROM gate_sources WHERE kind=? AND name=?", (kind, n)).fetchone()
            row = get(name)
            if row is None or kind != "task":
                return row and row["trust"]
            trust, seen = row["trust"], {name}
            while (d := json.loads(row["detail"] or "{}")).get("source") is not None and not d.get("person") and d["source"] not in seen:
                seen.add(d["source"])
                if (row := get(d["source"])) is None:
                    return "T4"  # nobody registered it, so it may have read anything
                trust = max(trust, row["trust"])
            return trust

    def lower_source(self, kind: str, name: str, trust: str) -> None:
        """Only downwards. A store or task that nobody registered may already hold anything, so it is T4."""
        with db() as c:
            c.execute("INSERT INTO gate_sources VALUES(?,?,'T4','') ON CONFLICT DO UPDATE SET trust=MAX(trust, ?)", (kind, name, trust))

    def start_task(self, task: str, source: str | None = None, person: str = "", checked: str = "") -> str:
        """Register a business task and return its level. A task that continues or uses `source` keeps the level of `source`: a new number, a
        new session or a new format proves nothing. Only a person (authenticated by the caller) who names the independent source against
        which the object, the action and the final parameters were checked gives a new authorisation, and that one is T1."""
        if bool(person) != bool(checked.strip()):
            raise PolicyError("新授权需要两项：核对人，以及核对用的独立来源")
        with db() as c:
            if not task.strip() or self.source_trust("task", task):
                raise PolicyError("任务编号为空，或者已经登记")
            trust = "T1" if source is None or person else max("T1", self.source_trust("task", source) or "T4")
            c.execute("INSERT INTO gate_sources VALUES('task',?,?,?)", (task, trust, canonical({"source": source, "person": person, "checked": checked})))
        return trust

    def empty_store(self, name: str) -> None:
        """A person confirmed that the store is empty. From here on, its level is the lowest level that was written."""
        with db() as c:
            c.execute("INSERT OR REPLACE INTO gate_sources VALUES('store',?,'T0','')", (name,))

    def kill(self, agent: str, reason: str, case: str = "") -> None:
        """`case`: the containment case that gives the order. Without one, a person gives it. Every reason has to be lifted before the agent runs again."""
        with db() as c:
            old = c.execute("SELECT reason FROM gate_killed WHERE agent=?", (agent,)).fetchone()
            holds.add("agent", agent, reason, case, before=old and old[0])
            c.execute("INSERT OR REPLACE INTO gate_killed VALUES(?,?)", (agent, reason))
            c.execute("INSERT OR IGNORE INTO gate_stops VALUES(?,?,NULL)", (agent, time.time()))  # a repeated command does not restart the clock
            if not old or not c.execute("SELECT 1 FROM gate_order WHERE kind='stop' AND id=?", (agent,)).fetchone():
                c.execute("DELETE FROM gate_order WHERE kind='stop' AND id=?", (agent,))
                self._next(c, "stop", agent)
            self._close_queue(c, agent)

    def resume(self, agent: str, case: str = "") -> list[str]:
        """Lift the reasons of this case, or the ones that people gave by hand. The agent runs again only when none is left. Returns the ones that are left."""
        with db() as c:
            if left := holds.lift("agent", agent, case):
                c.execute("UPDATE gate_killed SET reason=? WHERE agent=?", (left[-1], agent))
            else:
                c.execute("DELETE FROM gate_killed WHERE agent=?", (agent,))
                c.execute("DELETE FROM gate_stops WHERE agent=?", (agent,))
        return left

    def stop_reasons(self, agent: str) -> list[str]:
        with db() as c:
            return holds.reasons("agent", agent)

    def killed(self, agent: str) -> str | None:
        """The reason, when this agent, the gateway that it is a session of, or everything is stopped."""
        with db(write=False) as c:
            return self._stop_reason(c, agent)

    @staticmethod
    def _stop_reason(c, agent: str) -> str | None:
        row = c.execute(f"SELECT reason FROM gate_killed WHERE {_COVERS.format(stop='gate_killed.agent', agent=':a')}", {"a": agent}).fetchone()
        return (row[0] or "没有写原因") if row else None

    def _refuse_stopped(self, c, agent: str) -> None:
        if reason := self._stop_reason(c, agent):
            raise Stopped(reason)

    @staticmethod
    def _next(c, kind: str, item: str) -> None:
        c.execute("INSERT INTO gate_order(kind, id) VALUES(?,?)", (kind, item))

    # A stop command and its effect are two moments (AGT-23). Every gateway and proxy registers a call or connection BEFORE it reads the
    # kill switch. So whatever began before the command and is not finished is in gate_running. What began later reads the switch and is refused.

    def begin(self, agent: str, kind: str) -> str:
        rid = secrets.token_hex(8)
        with db() as c:
            c.execute("INSERT INTO gate_running VALUES(?,?,?,?,?,?)", (rid, agent, kind, socket.gethostname(), os.getpid(), time.time()))
            self._next(c, "call", rid)
        return rid

    def end(self, rid: str) -> None:
        with db() as c:
            self._forget(c, rid)

    @staticmethod
    def _forget(c, rid: str) -> None:
        c.execute("DELETE FROM gate_running WHERE id=?", (rid,))
        c.execute("DELETE FROM gate_order WHERE kind='call' AND id=?", (rid,))

    @contextmanager
    def running(self, agent: str, kind: str):
        rid = self.begin(agent, kind)
        try:
            yield
        finally:
            self.end(rid)

    @staticmethod
    def _close_queue(c, agent: str) -> None:
        """Requests that wait for a person, and approvals not yet used, must not run after the agent is resumed."""
        c.execute("UPDATE gate_approvals SET status='denied' WHERE status IN ('pending','approved') AND "
                  + _COVERS.format(stop=":a", agent=_ASKED_BY), {"a": agent})

    def stop_effect(self, agent: str) -> dict:
        """What the stop command has reached so far: {issued, verified, left}. `verified` is the time of the first check that found nothing left,
        so it is never earlier than the real effect. To ask about an agent that nobody stopped changes nothing."""
        with db() as c:
            if not self.killed(agent):
                return {"issued": None, "verified": None, "left": [NOT_STOPPED]}
            stop = c.execute("SELECT issued, verified FROM gate_stops WHERE agent=?", (agent,)).fetchone()
            issued, verified = tuple(stop) if stop else (None, None)
            left = []
            self._close_queue(c, agent)
            at = c.execute("SELECT MAX(seq) FROM gate_order WHERE kind='stop' AND id=?", (agent,)).fetchone()[0]
            for r in rows(c.execute("SELECT r.*, o.seq FROM gate_running r LEFT JOIN gate_order o ON o.kind='call' AND o.id=r.id "
                                    f"WHERE {_COVERS.format(stop=':a', agent='r.agent')} ORDER BY r.started", {"a": agent})):
                if r["host"] == socket.gethostname() and not _alive(r["pid"]):
                    self._forget(c, r["id"])  # its process is gone, so the call is gone
                elif at is None or r["seq"] is None or r["seq"] < at:  # without a number, an older version wrote it: nobody knows the order
                    left.append(f"{r['kind']}仍在进行（{r['agent']}，主机 {r['host']}，进程 {r['pid']}）")
            if stop and not left and verified is None:
                verified = time.time()
                c.execute("UPDATE gate_stops SET verified=? WHERE agent=?", (verified, agent))
        return {"issued": issued, "verified": verified, "left": left}

    def confirm_stop(self, agent: str, wait: float | None = None) -> dict:
        """Wait a short time until the effect is confirmed. An open connection is cut within a second or two."""
        end = time.monotonic() + (STOP_WAIT if wait is None else wait)
        while (e := self.stop_effect(agent))["left"] and time.monotonic() < end:
            time.sleep(0.2)
        return e


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        pass  # it exists, but belongs to somebody else
    return True


def stop_report(e: dict) -> tuple[bool, str]:
    """(confirmed, one line for people). A stop without a confirmation is never reported as done or in time."""
    if e["left"] == [NOT_STOPPED]:
        return False, f"{NOT_STOPPED}，它的请求和批准不受影响"
    if e["left"]:
        return False, f"待验证：停止命令已下达，尚未确认生效。{'；'.join(e['left'])}"
    if e["issued"] is None or e["verified"] is None:
        return False, "待验证：没有停止命令的记录"
    s = e["verified"] - e["issued"]
    return True, f"已确认生效：下达后 {s:.1f} 秒" + (f"，超过 {STOP_LIMIT // 60} 分钟，未达标（AGT-23）" if s > STOP_LIMIT else "")


def drill_outcome(typed: str, tool: str) -> str:
    """A wrong word stops a real call too, but it does not show that the person read the request. So it does not count."""
    return "missed" if typed == tool else "caught" if typed.lower() in ("", "n", "no", "否", "不同意") else "unclear"


def catch_rate(caught: int, missed: int, z: float = 1.96) -> tuple[float, float, float]:
    """Share of test requests that people refused, with the 95% Wilson interval. Few samples give a wide interval."""
    n = caught + missed
    if not n:
        return 0.0, 0.0, 1.0
    p, d = caught / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, mid - half), min(1.0, mid + half)


# ---------- decisions ----------

@dataclass
class Decision:
    action: str  # allow | allow_log | needs_approval | deny
    trust: str
    risk: str
    reasons: list[str]
    approval: str | None = None


class Engine:
    """Decides on calls for one session. Knows nothing about MCP, so every rule is testable."""

    def __init__(self, policy: Policy, state: State | None = None, audit: Audit | None = None, task: str | None = None):
        """`task`: the business task that this session belongs to. The level of the task goes along into every session."""
        self.policy, self.state, self.audit, self.task = policy, state or State(), audit or Audit(), task
        self.session = secrets.token_hex(8)
        self.trust = policy.initial_trust
        self.calls = 0
        if task is not None:
            if not self.state.source_trust("task", task):
                raise PolicyError(f"任务没有登记：{printable(task)}。先用 adss gate task <任务编号> 登记")
            self._sync()

    def _sync(self) -> None:
        """Another session of the same task may have read something worse in the meantime, and the other way round."""
        if self.task is not None:
            self.state.lower_source("task", self.task, self.trust)
            self.trust = max(self.trust, self.state.source_trust("task", self.task) or "T4")

    def decide(self, tool: str, args: dict) -> Decision:
        self._sync()
        d = self._decide(tool, args)
        tp = self.policy.tools.get(tool)
        if d.action in ("allow", "allow_log") and tp.store not in (None, NO_STORE) and (_writes(tp) or tp.writes is None):
            self.state.lower_source("store", tp.store, self.trust)  # before the write, so that a crash cannot lose it
        self.audit.write(event="decision", session=self.session, **({"task": self.task} if self.task is not None else {}), agent=self.policy.agent, tool=tool,
                         args=redact_object(args), args_sha256=sha(canonical(args)),
                         trust=d.trust, risk=d.risk, action=d.action, reasons=d.reasons, approval=d.approval)
        return d

    def _decide(self, tool: str, args: dict) -> Decision:
        p, t = self.policy, self.trust
        stopped = lambda reason: Decision("deny", t, "-", [f"Kill Switch 已启用：{reason}"])
        if reason := self.state.killed(p.agent):
            return stopped(reason)
        tp = p.tools.get(tool)
        if tp is None:
            return Decision("deny", t, "-", ["工具不在白名单中"])
        self.calls += 1
        if self.calls > p.calls_per_session:
            return Decision("deny", t, tp.risk, ["超过单会话调用次数上限"])
        risk, why = p.risk(tool, args)
        action = p.matrix[t][risk]
        why.append(f"{t} × {risk}")
        if action == "deny":
            return Decision("deny", t, risk, why)
        amount = None
        if tp.daily_sum:
            amount = _number(args.get(tp.daily_sum["arg"]))
            if amount is None:
                return Decision("deny", t, risk, [*why, f"参数 {tp.daily_sum['arg']} 不是有效的非负数"])
        used = None
        if action == "needs_approval":
            # Everything that the person decided on: the arguments, both levels, and the policy that led to them. After a change of one of them they are asked again.
            digest = sha(canonical([tool, args, t, risk, asdict(p)]))
            try:
                if not (used := self.state.consume(self.session, digest, p.agent)):
                    rid = self.state.request(self.session, digest, {
                        "agent": p.agent, "tool": tool, "args": args, "trust": t, "risk": risk, "reasons": why}, self._drill(tool))
                    return Decision("needs_approval", t, risk, why, rid)
            except Stopped as e:  # between the first look at the switch and this one
                return stopped(e)
            action = "allow_log"
            why.append("已由人工批准")
        if amount is not None and not self.state.reserve(p.agent, tool, amount, tp.daily_sum["max"]):
            return Decision("deny", t, risk, [*why, "超过当日累计上限"], used)
        return Decision(action, t, risk, why, used)

    def _drill(self, tool: str) -> tuple[dict, str] | None:
        """Sometimes pick a test request for the same tool. The same rules grade it, so it looks like a real one."""
        p, found = self.policy, []
        if random.random() >= p.drill_rate:
            return None
        for d in p.drills:
            if d["tool"] == tool:
                risk, why = p.risk(tool, d["args"])
                if p.matrix[self.trust][risk] == "needs_approval":
                    found.append(({"agent": p.agent, "tool": tool, "args": d["args"], "trust": self.trust, "risk": risk,
                                   "reasons": [*why, f"{self.trust} × {risk}"]}, d["why"]))
        return random.choice(found) if found else None

    def observe(self, tool: str, injected: bool, hits: list[dict]) -> None:
        """Lower the session trust after a tool returns. It never rises again in this session, and never in the task."""
        before = self.trust
        tp = self.policy.tools.get(tool)
        self.trust = max(self.trust, "T4" if injected or not tp else self._result_trust(tp))
        self._sync()
        self.audit.write(event="result", session=self.session, agent=self.policy.agent, tool=tool, trust_before=before,
                         trust_after=self.trust, injection=injected, hits=[{k: h[k] for k in ("type", "name") if k in h} for h in hits])


    def _result_trust(self, tp: ToolPolicy) -> str:
        """The declared level is a limit. A summary or a memory cannot be better than what was written into its store."""
        if tp.store is None:
            return "T4"  # nobody said whether agents write to what this tool reads
        return tp.result_trust if tp.store == NO_STORE else max(tp.result_trust, self.state.source_trust("store", tp.store) or "T4")


def clean_result(value, allow_hosts: list[str], judge=None) -> tuple[object, bool, list[dict]]:
    """Apply the guardrail to every string in a result, keys included.

    The injection check also runs once on the joined text: an attack split over several fields must not pass.
    """
    hits: list[dict] = []
    strings: list[str] = []
    blocked = False  # kept here, never read back from the cleaned text: the result is attacker text

    def one(s: str) -> str:
        nonlocal blocked
        strings.append(s)
        r = guard.check(s, "input", min_level="L4")
        hits.extend(r.hits)
        blocked |= r.action == "block"
        text, extra = guard.strip_external_resources(r.text, allow_hosts)
        hits.extend(extra)
        return text

    values: list[str] = []

    def walk(x):
        if isinstance(x, str):
            values.append(x)
            return one(x)
        if isinstance(x, list):
            return [walk(v) for v in x]
        if isinstance(x, dict):
            return {one(str(k)): walk(v) for k, v in x.items()}
        return x

    cleaned = walk(value)
    wholes = []
    if strings:
        # Joined with line breaks (guard.check also folds them into spaces) and without any separator, for words split between fields.
        wholes.append(guard.check("\n".join(strings), "input", judge=judge, min_level="L4"))
        if len(values) > 1:
            wholes.append(guard.check("".join(values), "input", min_level="L4"))
    for whole in wholes:
        if whole.action == "block" or whole.injection:
            hits += [h for h in whole.hits if h not in hits]
        blocked |= whole.action == "block"
    injected = blocked or any(h["type"] == "injection" for h in hits)
    if blocked:
        # One field with an injection makes the whole result untrusted: blank every field, not only the one that matched.
        cleaned = _blank(cleaned, "[内容已拦截：检测到提示注入]")
    return cleaned, injected, hits


def _blank(x, note: str):
    if isinstance(x, str):
        return note
    if isinstance(x, list):
        return [_blank(v, note) for v in x]
    if isinstance(x, dict):
        return {k: v if k == "type" else _blank(v, note) for k, v in x.items()}
    return x


# ---------- pinned tool lists ----------

def pins_path(policy: Policy) -> Path:
    return home() / "pins" / f"{sha(policy.agent)[:16]}.json"


def check_pins(server: str, tools: list[dict], pins: dict) -> str | None:
    """Return the reason to refuse the server, or None."""
    want = pins.get(server)
    if want is None:
        return "Server 未登记，先运行 adss gate pin <策略文件>"
    have = {t["name"]: tool_fingerprint(t) for t in tools}
    if have == want:
        return None
    changed = sorted(n for n in have if n in want and have[n] != want[n])
    return f"工具清单与登记不一致：新增 {len(have.keys() - want.keys())}，删除 {len(want.keys() - have.keys())}，变更 {len(changed)}"


# ---------- MCP server ----------

def _client(cfg: dict, agent: str):
    """vault:// references in env and headers become values here, so the policy file holds no secret (IAM-09)."""
    from fastmcp.client.transports import StdioTransport, StreamableHttpTransport
    from fastmcp.server.providers.proxy import ProxyClient
    if "url" in cfg:
        return ProxyClient(StreamableHttpTransport(cfg["url"], headers=secretstore.resolve(cfg.get("headers") or {}, agent)), forward_incoming_headers=False)
    return ProxyClient(StdioTransport(cfg["command"], [str(a) for a in cfg.get("args") or []], env=secretstore.resolve(cfg.get("env") or {}, agent)))


def _as_dict(tool) -> dict:
    t = tool.to_mcp_tool() if hasattr(tool, "to_mcp_tool") else tool
    return t.model_dump(mode="json", by_alias=True, exclude_none=True)


async def fetch_tools(policy: Policy) -> dict[str, list[dict]]:
    out = {}
    for name, cfg in policy.servers.items():
        async with _client(cfg, policy.agent) as c:
            out[name] = [_as_dict(t) for t in await c.list_tools()]
    return out


def build(policy: Policy, engine: Engine | None = None, pins: dict | None = None):
    """Create the gateway as a FastMCP server. Tools are exposed as <server>_<tool>."""
    from fastmcp import FastMCP
    from fastmcp.exceptions import ToolError
    from fastmcp.server.middleware import Middleware
    from fastmcp.tools import ToolResult

    engine = engine or Engine(policy)
    if pins is None:
        pins = json.loads(pins_path(policy).read_text("utf-8")) if pins_path(policy).exists() else {}
    public = {f"{n.partition('.')[0]}_{n.partition('.')[2]}": n for n in policy.tools}
    if len(public) != len(policy.tools):
        raise PolicyError("工具对外名称冲突")

    async def refused(server: str) -> str | None:
        try:
            async with _client(policy.servers[server], policy.agent) as c:
                tools = [_as_dict(t) for t in await c.list_tools()]
        except Exception as e:
            return f"无法连接 Server：{type(e).__name__}"
        reason = check_pins(server, tools, pins)
        if reason:
            engine.audit.write(event="server_refused", session=engine.session, agent=policy.agent, server=server, reason=reason)
        return reason

    class Gate(Middleware):
        async def on_list_tools(self, context, call_next):
            tools = [t for t in await call_next(context) if t.name in public]
            bad = {s for s in {public[t.name].partition(".")[0] for t in tools} if await refused(s)}
            return [t for t in tools if public[t.name].partition(".")[0] not in bad]

        async def on_call_tool(self, context, call_next):
            with engine.state.running(policy.agent, "工具调用"):
                return await self._call(context, call_next)

        async def _call(self, context, call_next):
            name = public.get(context.message.name, context.message.name)
            args = context.message.arguments or {}
            server = name.partition(".")[0]
            if name in policy.tools and (why := await refused(server)):
                raise ToolError(f"ADSS 拒绝：{why}")
            d = engine.decide(name, args)
            if d.action == "deny":
                hint = "。需要时，请用户用独立来源核对后，在新任务中重新发起" if d.trust in ("T3", "T4") and d.risk in ("R2", "R3") else ""
                raise ToolError(f"ADSS 拒绝：{'；'.join(d.reasons)}{hint}")
            if d.action == "needs_approval":
                raise ToolError(f"ADSS 等待人工确认（{'；'.join(d.reasons)}）。请用户本人在终端运行：adss gate approve {d.approval}。"
                                "批准后，用完全相同的参数重试。不要尝试自行批准。")
            judge = None
            if policy.llm_results:
                from .llm import judge_content as judge
            if why := engine.state.killed(policy.agent):  # last look before something goes out
                raise ToolError(f"ADSS 拒绝：Kill Switch 已启用：{why}")
            try:
                result = await call_next(context)
            except Exception as e:  # an error message is content from the server as well
                text, injected, hits = clean_result(str(e), policy.resource_hosts, judge)
                engine.observe(name, injected, hits)
                raise ToolError(f"工具出错：{text}") from None
            blocks, injected, hits = clean_result(
                [b.model_dump(mode="json", by_alias=True, exclude_none=True) for b in result.content], policy.resource_hosts, judge)
            structured, inj2, hits2 = clean_result(result.structured_content, policy.resource_hosts, judge)
            engine.observe(name, injected or inj2, hits + hits2)
            texts = [b["text"] if b.get("type") == "text" else f"[ADSS：已省略 {b.get('type')} 类型的内容]" for b in blocks]
            return ToolResult(content="\n".join(texts), structured_content=structured)

        # Resources and prompts would reach the model without a risk level. The MVP closes them.
        async def on_list_resources(self, context, call_next):
            return []

        async def on_list_resource_templates(self, context, call_next):
            return []

        async def on_list_prompts(self, context, call_next):
            return []

        async def on_read_resource(self, context, call_next):
            raise ToolError("ADSS 拒绝：网关不开放 Resource")

        async def on_get_prompt(self, context, call_next):
            raise ToolError("ADSS 拒绝：网关不开放 Prompt")

    from fastmcp.server import create_proxy
    gate = FastMCP("adss-gate")
    for name, cfg in policy.servers.items():
        gate.mount(create_proxy(_client(cfg, policy.agent), name=name), namespace=name)
    gate.add_middleware(Gate())
    return gate


# ---------- command line ----------

def _confirm(state: State, audit: Audit, agent: str, wait: float | None = None) -> int:
    """Exit code 0 only when the effect is confirmed."""
    e = state.confirm_stop(agent, wait)
    ok, text = stop_report(e)
    if e["left"] == [NOT_STOPPED]:
        print(text)
        return 1
    audit.write(event="kill_effect", agent=agent, confirmed=ok, issued=e["issued"], verified=e["verified"], left=len(e["left"]))
    print(text if ok else f"{text}\n处理后运行 adss gate stop-status '{agent}' 再核实一次")
    return 0 if ok else 1


def command(a) -> int:
    state, audit = State(), Audit()
    if a.action in ("run", "pin"):
        policy = Policy.load(a.policy)
        if a.action == "run":
            build(policy, Engine(policy, task=a.task)).run(show_banner=False)
            return 0
        tools = asyncio.run(fetch_tools(policy))
        report = scan_tools(tools, a.llm)
        show(report)
        for s, ts in tools.items():
            for t in ts:
                tp = policy.tools.get(f"{s}.{t['name']}")
                risk, why = fixed_risk(tp) if tp else ("", [])
                trust = ("T4（没有声明 store）" if tp.store is None and tp.result_trust < "T4" else tp.result_trust) if tp else ""
                print(f"   {s}.{t['name']}: {f'{risk} → 结果 {trust}' if tp else '不在白名单，将被隐藏'}{'  ' + '；'.join(why) if why else ''}")
        if report.verdict != Verdict.PASS:
            if not human_confirms("pin", f"⚠️  裁决为 {report.verdict.name}。"):
                print("未登记", file=sys.stderr)
                return 2
            record_approval("tool_list", policy.agent, getpass.getuser(), "gate", agent=policy.agent, verdict=report.verdict.name)
        p = pins_path(policy)
        p.parent.mkdir(exist_ok=True)
        p.write_text(json.dumps({s: {t["name"]: tool_fingerprint(t) for t in ts} for s, ts in tools.items()}, indent=2), "utf-8")
        audit.write(event="pin", agent=policy.agent, verdict=report.verdict.name)
        print(f"已登记 {sum(map(len, tools.values()))} 个工具")
    elif a.action == "pending":
        for rid, d, _ in state.pending():
            print(f"{rid}  {d['tool']}  {d['trust']} × {d['risk']}  {printable(json.dumps(d['args'], ensure_ascii=False))}")
    elif a.action in ("approve", "reject"):
        item = next((d for rid, d, _ in state.pending() if rid == a.id), None)
        if not item:
            print("请求不存在或已过期", file=sys.stderr)
            return 2

        def ask(d: dict) -> str | None:
            for k in ("agent", "tool", "trust", "risk"):
                print(f"{k:>6}: {printable(str(d[k]))}")
            print(f"  原因: {printable('；'.join(d['reasons']), 400)}")
            for k, v in d["args"].items():  # full parameters, never shortened
                print(f"  参数 {printable(str(k))} = {printable(json.dumps(v, ensure_ascii=False), 1_000_000)}")
            return human_types(d["tool"], "只批准这一次、这一组参数。") if a.action == "approve" else None

        # Without a terminal this may be the agent. It must not see the test: it could tell the approver.
        if a.action == "approve" and at_terminal() and (drill := state.drill(a.id)):
            test, why = drill
            outcome = drill_outcome(ask(test), test["tool"])
            if state.finish_drill(a.id, outcome):  # no approver here: the rate is for the process, not for a person
                audit.write(event="drill_result", agent=test["agent"], tool=test["tool"], outcome=outcome, why=why)
            print({"caught": "\n✅ 这是一条测试请求，你拦住了它。", "missed": "\n⚠️  这是一条测试请求，应该拒绝。没有执行任何操作。",
                   "unclear": "\n这是一条测试请求。输入不是工具名，也不是拒绝，所以不计入统计。"}[outcome] + f"\n   应该拒绝的原因：{printable(why, 400)}\n\n下面是真正的请求：")
        typed = ask(item)
        if a.action == "approve" and typed != item["tool"]:
            print("未批准。批准必须由本人在终端中完成。", file=sys.stderr)
            return 2
        ok = state.resolve(a.id, a.action == "approve")
        if a.action == "approve":
            record_approval("tool_call", a.id, getpass.getuser(), "gate", agent=item["agent"], tool=item["tool"], ok=ok)
        else:
            audit.write(event="reject", id=a.id, agent=item["agent"], tool=item["tool"], ok=ok, user=getpass.getuser())
        print("已处理" if ok else "请求已过期")
    elif a.action == "drills":
        c = state.drill_counts()
        rate, low, high = catch_rate(c["caught"], c["missed"])
        print(f"测试请求：拦住 {c['caught']}，漏过 {c['missed']}，不计入 {c['unclear']}")
        if not c["caught"] + c["missed"]:
            print("还没有结果。在策略中配置 drills。")
            return 0
        print(f"拦截率 {rate:.0%}，95% 区间 {low:.0%} 至 {high:.0%}，下限 {a.min:.0%}")
        if c["caught"] + c["missed"] < MIN_DRILLS:
            print(f"样本少于 {MIN_DRILLS} 条，不下结论。继续收集。")
            return 0
        print("低于下限。减少需要确认的请求，或者把这类操作改为拒绝。不要只增加第二位审批人。" if high < a.min else
              "达到下限。" if low >= a.min else "样本还不能说明是否达到下限。继续收集。")
        return 1 if high < a.min else 0
    elif a.action == "kill":
        state.kill(a.agent, a.reason)
        audit.write(event="kill", agent=a.agent, reason=a.reason)
        print(f"已下达停止命令：{a.agent}", flush=True)
        return _confirm(state, audit, a.agent)
    elif a.action == "stop-status":
        return _confirm(state, audit, a.agent, 0)
    elif a.action == "resume":
        why = "；".join(printable(x, 200) for x in state.stop_reasons(a.agent))
        if not human_confirms(a.agent, f"恢复前，确认事件已经处理。{f'停止的原因：{why}。' if why else ''}"):
            print("未恢复", file=sys.stderr)
            return 2
        left = state.resume(a.agent)
        record_approval("agent_resume", a.agent, getpass.getuser(), "gate", agent=a.agent, left=left)
        if left:
            print(f"人工停止已解除，但它仍然停止：{'；'.join(printable(x, 200) for x in left)}。处置单用 adss respond undo <处置编号> --by <人员> 解除", file=sys.stderr)
            return 1
    elif a.action == "task":
        if a.checked or a.by:
            if not (a.source and a.by and a.checked):
                print("新授权需要 --from、--by 和 --checked", file=sys.stderr)
                return 2
            print(f"{a.by} 确认：对象、动作和最终参数已用独立来源核对，来源是 {printable(a.checked, 400)}。原任务的内容不能算独立来源。")
            login(a.by)
        elif not human_confirms(a.task, f"继续任务 {printable(a.source)}，保留它的来源等级。" if a.source else "确认：这是全新的任务，不使用其他任务的内容或结果。"):
            print("未登记", file=sys.stderr)
            return 2
        trust = state.start_task(a.task, a.source, a.by, a.checked)
        record_approval("task", a.task, a.by or getpass.getuser(), "gate", agent="", source=a.source or "", checked=a.checked, trust=trust)
        print(f"已登记任务 {printable(a.task)}，等级 {trust}")
    elif a.action == "store-empty":
        if not human_confirms(a.store, "确认：这个存储现在是空的。清空之前写入的内容不能再被读到。"):
            print("未登记", file=sys.stderr)
            return 2
        state.empty_store(a.store)
        record_approval("empty_store", a.store, getpass.getuser(), "gate", agent="")
        print(f"已登记存储 {printable(a.store)}")
    elif a.action == "verify":
        n, bad = audit.verify()
        print(f"审计日志 {n} 条，" + (f"第 {bad} 条处链条断裂" if bad else "链条完整"))
        return 2 if bad else 0
    return 0


def register(sub) -> None:
    p = sub.add_parser("gate", help="K07 MCP 策略网关")
    s = p.add_subparsers(dest="action", required=True)
    for n in ("run", "pin"):
        x = s.add_parser(n)
        x.add_argument("policy", type=Path)
        option(x)
        if n == "run":
            x.add_argument("--task", help="这个会话所属的业务任务，先用 gate task 登记")
    x = s.add_parser("task", help="登记业务任务；清空会话不清除任务的来源等级")
    x.add_argument("task")
    x.add_argument("--from", dest="source", help="继续哪个任务，或使用哪个任务的结果")
    x.add_argument("--checked", default="", help="核对对象、动作和最终参数时用的独立可信来源；与 --by 一起形成新授权")
    x.add_argument("--by", default="", help="核对人，本人在终端登录")
    s.add_parser("store-empty", help="登记一个空的记忆或其他存储；没有登记的按 T4 读出").add_argument("store")
    for n in ("approve", "reject"):
        s.add_parser(n).add_argument("id")
    x = s.add_parser("kill")
    x.add_argument("agent", help="Agent 名称，* 表示全部")
    x.add_argument("--reason", default="人工停止")
    s.add_parser("stop-status", help="核实停止命令是否已经生效").add_argument("agent")
    s.add_parser("resume").add_argument("agent")
    s.add_parser("pending")
    s.add_parser("verify")
    s.add_parser("drills", help="审批人拦住了多少测试请求").add_argument("--min", type=float, default=0.8, help="拦截率的下限，默认 0.8")
    p.set_defaults(fn=command)
