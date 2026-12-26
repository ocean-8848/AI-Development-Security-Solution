"""K07 MCP policy gateway: T x R matrix, taint tracking of trust and of data level, approvals, test requests for approvers, budgets, pinned tools, kill switch, audit log."""
from __future__ import annotations

import asyncio
import getpass
import hmac
import json
import math
import random
import re
import secrets
import sqlite3
import sys
import time
from contextlib import closing
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

import yaml

from . import dlp, guard, people, secretstore
from .llm import option
from .models import Verdict, home, printable
from .people import PeopleError, at_terminal, human_confirms, human_types, record_approval
from .scan import scan_tools, show, tool_fingerprint
from .store import Audit, canonical, db, emit, in_transaction, sha
from .textrules import normalise

ACTIONS = ["allow", "allow_log", "needs_approval", "deny"]  # ordered by strictness. Old policy files write "approve"
MATRIX = {  # handbook chapter 07, section 4.0.2
    "T0": {"R0": "allow", "R1": "allow", "R2": "allow_log", "R3": "needs_approval"},
    "T1": {"R0": "allow", "R1": "allow_log", "R2": "allow_log", "R3": "needs_approval"},
    "T2": {"R0": "allow", "R1": "allow_log", "R2": "needs_approval", "R3": "needs_approval"},
    "T3": {"R0": "allow_log", "R1": "allow_log", "R2": "needs_approval", "R3": "deny"},
    "T4": {"R0": "allow_log", "R1": "needs_approval", "R2": "deny", "R3": "deny"},
}
LEVELS = ("L1", "L2", "L3", "L4")  # handbook chapter 01, section 4.5
UNLABELLED = "L3"  # data without a level counts as L3 until its owner decides
MARK_CHARS, MARK_VALUES = 100_000, 100_000  # literal repeats only inform, so their cost is capped. The data level has no cap
APPROVAL_TTL = 30 * 60
TRIAL_DAYS = 60  # a trial cannot become the permanent state
AFTER_REFUSAL = 10 * 60  # an action with side effects this soon after a refusal is marked in the audit log
LIST_TIMEOUT = 30  # seconds. One server that never answers must not take the tools of the others away
MIN_DRILLS = 10  # fewer answers give no verdict on the approvers
UNDO = {"R0": "只读，没有需要撤销的内容", "R1": "读取机密数据或写入隔离环境，读出的内容不能收回", "R2": "有外部副作用，可以撤销",
        "R3": "不可逆或高影响，不能撤销"}  # handbook chapter 01, section 4.2


class PolicyError(RuntimeError):
    pass


class ApprovalError(PolicyError):
    """This person may not decide on this request."""


# ---------- policy ----------

@dataclass
class ToolPolicy:
    risk: str
    result_trust: str = "T4"
    escalate: list[dict] = field(default_factory=list)
    daily_sum: dict | None = None
    result_level: str | None = None  # the highest data level its results may hold. None: UNLABELLED
    max_level: str | None = None     # the highest data level that may flow into it. None: no limit, as in older policy files
    over_level: str = "needs_approval"  # above max_level: needs_approval counts the call as R3, deny refuses it always


def level_error(tp) -> str | None:
    """Also for the catalog of mcphub. Levels are compared as text, so a wrong one could switch the check off."""
    if any(v is not None and v not in LEVELS for v in (tp.result_level, tp.max_level)):
        return "result_level 和 max_level 必须是 L1–L4"
    if tp.over_level not in ("needs_approval", "deny"):
        return "over_level 必须是 needs_approval 或 deny"
    if tp.over_level == "deny" and tp.max_level is None:
        return "over_level 需要同时写 max_level"
    return None


def without_levels(tools: dict) -> list[str]:
    """What the owner still has to decide, one line for each tool."""
    text = {"result_level": f"result_level（返回内容按 {UNLABELLED} 处理）", "max_level": "max_level（不限制流入的数据）"}
    return [f"{n}：没有写 " + "、".join(text[k] for k in text if getattr(t, k) is None) for n, t in tools.items()
            if t.result_level is None or t.max_level is None]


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
    trial_until: date | None = None  # up to and including this day, R0-R2 are only recorded

    @property
    def labelled(self) -> bool:
        """Without any level in the policy, nothing about data levels is reported: the file is older than the feature."""
        return any(t.result_level or t.max_level for t in self.tools.values())

    @classmethod
    def load(cls, path: Path) -> "Policy":
        raw = yaml.safe_load(Path(path).read_text("utf-8"))
        unknown = set(raw) - {"agent", "servers", "tools", "initial_trust", "matrix", "limits", "resource_hosts", "egress_allowlist", "llm_results", "drills", "trial_until"}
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
            if why := level_error(tp):
                raise PolicyError(f"{name}：{why}")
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
        rate, drills = _load_drills(raw.get("drills"), tools, matrix)
        return cls(raw["agent"], raw["servers"], tools, trust, matrix,
                   int((raw.get("limits") or {}).get("calls_per_session", 300)), guard.resource_hosts(raw, "egress_allowlist"),
                   bool(raw.get("llm_results")), rate, drills, trial_end(raw.get("trial_until")))


def trial_end(v) -> date | None:
    """A trial always ends by itself. Afterwards the gateway enforces, without anyone changing a file."""
    if v is None:
        return None
    if type(v) is not date:
        raise PolicyError("trial_until 必须是日期，例如 2027-01-31")
    if v > date.today() + timedelta(days=TRIAL_DAYS):
        raise PolicyError(f"trial_until 最多是 {TRIAL_DAYS} 天之后")
    return v


def _load_drills(raw: dict | None, tools: dict[str, ToolPolicy], matrix: dict) -> tuple[float, list[dict]]:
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
        if d["tool"] not in tools:
            raise PolicyError(f"测试请求的工具不在白名单中：{d['tool']}")
        risk, _ = effective_risk(tools[d["tool"]], d["args"])
        if not any(row[risk] == "needs_approval" for row in matrix.values()):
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


def _strings(x) -> list[str]:
    if isinstance(x, dict):
        return [s for k, v in x.items() for s in (str(k), *_strings(v))]
    if isinstance(x, list):
        return [s for v in x for s in _strings(v)]
    return [x] if isinstance(x, str) else []


def _holds_l4(args: dict) -> bool:
    # JSON keeps a field name next to its value, but escapes line breaks and quotes. So the plain strings are checked too.
    return any(guard.check(t, "output", min_level="L4").data_level == "L4" for t in (canonical(args), "\n".join(_strings(args))))


def effective_risk(tp: ToolPolicy, args: dict) -> tuple[str, list[str]]:
    """Base risk, raised by arguments. A missing or malformed argument raises it too."""
    risk, why = tp.risk, []
    for rule in tp.escalate:
        v = args.get(rule["arg"])
        if "gt" in rule:
            n = _number(v)
            hit = n is None or n > rule["gt"]
        else:
            values = v if isinstance(v, list) else [v]
            hit = not values or not all(isinstance(x, str) and re.fullmatch(rule["not_match"], x) for x in values)
        if hit and rule["to"] > risk:
            risk = rule["to"]
            why.append(f"参数 {rule['arg']} 触发升级到 {rule['to']}")
    if risk == "R2" and _holds_l4(args):
        risk = "R3"
        why.append("参数含 L4 数据，升级到 R3")
    return risk, why


# ---------- data levels ----------

_TOKEN = re.compile(r"[a-z0-9][a-z0-9._%+@-]{4,}[a-z0-9]")
_DATE = re.compile(r"(?:19|20)\d\d-?[01]\d-?[0-3]\d(?:t[\d.z+-]*)?")


def _leaves(x) -> list[str]:
    if isinstance(x, dict):
        return [s for k, v in x.items() for s in (str(k), *_leaves(v))]
    if isinstance(x, (list, tuple)):
        return [s for v in x for s in _leaves(v)]
    return [] if x is None or isinstance(x, bool) else [str(x)]


def _marks(x, key: bytes) -> tuple[set, int]:
    """Keyed hashes of what identifies a value: numbers, IDs and addresses of 6 characters or more, and passages of running text.

    Also what is left of the budget of characters. Nothing left: the rest was not looked at.
    """
    out, left = set(), MARK_CHARS
    for s in dict.fromkeys(_leaves(x)):
        s = s[:left].encode("utf-8", "replace").decode()  # a lone surrogate cannot be hashed
        left -= len(s)
        t = normalise(s).lower()
        for view in {t, re.sub(r"(?<=\d)[ -](?=\d)", "", t)}:  # 138 0013 8000 is 13800138000
            out |= {hmac.digest(key, w.encode(), "sha256") for w in _TOKEN.findall(view)
                    if ("@" in w or re.search(r"\d", w)) and not _DATE.fullmatch(w)}
        out |= dlp.fingerprints(s)
        if left <= 0:
            break
    return out, left


def _found(tp: ToolPolicy | None, result, hits: list[dict]) -> tuple[str, list[str]]:
    """The data level that the guardrail recognises in a result, and by what. The result is already cleaned of L4: `hits` tell of that.

    Two exceptions keep normal work possible. A public page of an outside source stays public with a phone number on it. An e-mail
    address says who wrote a record, and is in nearly every internal one: alone it does not overrule the level that the owner wrote.
    """
    if tp and tp.result_level == "L1" and tp.result_trust >= "T3":
        return "L1", []
    seen = [h for h in hits if h.get("level")] + guard.redact_sensitive(normalise("\n".join(_leaves(result))), "L3")[1]
    if tp and tp.result_level:
        seen = [h for h in seen if h["name"] != "email"]
    level = max((h["level"] for h in seen), default="L1")
    return level, sorted({h["name"] for h in seen if h["level"] == level})


# ---------- state ----------

# A test request lives in gate_drills and never in gate_approvals, the only table that consume() reads. So it can never run.
SCHEMA = """CREATE TABLE IF NOT EXISTS gate_approvals(id TEXT PRIMARY KEY, session TEXT, digest TEXT, detail TEXT, created REAL, status TEXT,
 UNIQUE(session, digest, created));
CREATE TABLE IF NOT EXISTS gate_spend(day TEXT, agent TEXT, tool TEXT, total REAL, PRIMARY KEY(day, agent, tool));
CREATE TABLE IF NOT EXISTS gate_killed(agent TEXT PRIMARY KEY, reason TEXT);
CREATE TABLE IF NOT EXISTS gate_drills(id TEXT PRIMARY KEY, detail TEXT, why TEXT, outcome TEXT);
CREATE TABLE IF NOT EXISTS gate_lowered(session TEXT PRIMARY KEY, tool TEXT, trust TEXT, injected INTEGER);
CREATE TABLE IF NOT EXISTS gate_decisions(id TEXT PRIMARY KEY, person TEXT, approved INTEGER, day TEXT, at REAL);
CREATE TABLE IF NOT EXISTS gate_rules(one INTEGER PRIMARY KEY CHECK(one=1), rules TEXT, person TEXT, at REAL);"""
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
            ready = c.execute("SELECT 1 FROM sqlite_master WHERE name='gate_rules'").fetchone()  # the newest table
        if not ready:
            with db(SCHEMA):
                pass

    def request(self, session: str, digest: str, detail: dict, drill: tuple[dict, str] | None = None) -> str:
        """`drill` is (detail, why). The approver sees it first when they open this request."""
        with db() as c:
            row = c.execute("SELECT id FROM gate_approvals WHERE session=? AND digest=? AND status='pending' AND created>?",
                            (session, digest, time.time() - APPROVAL_TTL)).fetchone()
            if row:
                return row[0]
            rid = secrets.token_hex(4)
            c.execute("INSERT INTO gate_approvals VALUES(?,?,?,?,?,'pending')", (rid, session, digest, canonical(detail), time.time()))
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
                "SELECT id, detail, created FROM gate_approvals WHERE status='pending' AND created>? ORDER BY created",
                (time.time() - APPROVAL_TTL,))]

    def resolve(self, rid: str, approved: bool, person: str | None = None, **seen) -> bool:
        """False: the request is gone. With approval rules in force, `person` has logged in, and what they may do is checked here, in the
        transaction that makes the change. The audit event comes before the commit: no approval without a name in the log."""
        try:
            with db() as c:
                row = c.execute("SELECT detail FROM gate_approvals WHERE id=? AND status='pending' AND created>?",
                                (rid, time.time() - APPROVAL_TTL)).fetchone()
                if not row:
                    return False
                d, rules = json.loads(row[0]), self.rules()
                if (rules is None) != (person is None):
                    raise ApprovalError("审批规则已启用，审批人需要登录" if person is None else "审批规则没有启用")
                if rules and (why := self.why_not(d, person) if approved else self.why_hidden(d, person)):
                    raise ApprovalError(why)
                c.execute("UPDATE gate_approvals SET status=?, created=? WHERE id=?", ("approved" if approved else "denied", time.time(), rid))
                if person:
                    c.execute("INSERT INTO gate_decisions VALUES(?,?,?,?,?)", (rid, person, int(approved), date.today().isoformat(), time.time()))
                    info = {"agent": d["agent"], "tool": d["tool"], "risk": d["risk"], "args_sha256": sha(canonical(d["args"])),
                            "requester": requester(rules, d["agent"]), "ok": True, **seen}
                    if approved:
                        record_approval("tool_call", rid, person, "gate", **info)
                    else:
                        emit("reject", "gate", id=rid, user=person, **info)
                return True
        except ApprovalError as e:
            emit("approval_refused", "gate", id=rid, user=person or "", approve=approved, reason=str(e))
            raise

    def rules(self) -> dict | None:
        """The approval rules in force (module approvals). They are stored beside the requests, so the page and the terminal cannot differ."""
        with db(write=False) as c:
            row = c.execute("SELECT rules FROM gate_rules").fetchone()
            return json.loads(row[0]) if row else None

    def set_rules(self, rules: dict | None, person: str) -> None:
        """What was approved under other rules and not used yet is void."""
        with db() as c:
            c.execute("DELETE FROM gate_rules")
            if rules is not None:
                c.execute("INSERT INTO gate_rules VALUES(1,?,?,?)", (canonical(rules), person, time.time()))
            c.execute("UPDATE gate_approvals SET status='void' WHERE status='approved'")
            emit("approval_rules", "gate", user=person, active=rules is not None, rules_sha256=sha(canonical(rules)))

    def why_hidden(self, d: dict, person: str) -> str | None:
        """Why this person may not read or refuse a request. The arguments can hold confidential data."""
        rules = self.rules() or {}
        try:
            role = people.get(person)["role"]
        except PeopleError as e:
            return str(e)
        if role in rules.get("approve", {}).get(d.get("risk"), {}).get("roles", []) or _same(requester(rules, d.get("agent", "")), person):
            return None
        return f"你的角色（{role}）不能审批 {d.get('risk')} 请求"

    def why_not(self, d: dict, person: str) -> str | None:
        """Why this person may not approve this request now. None: they may. Whatever the rules do not name is not allowed."""
        if why := self.why_hidden(d, person):
            return why
        rules = self.rules()
        rule, role, asked = rules["approve"].get(d["risk"]), people.get(person)["role"], requester(rules, d["agent"])
        if not rule or role not in rule["roles"]:
            return f"你的角色（{role}）不能批准 {d['risk']} 请求"
        if d["risk"] == "R3" or not rule["self"]:  # for R3 whatever the stored rules say (IAM-08)
            if not asked:
                return "不知道这次请求由谁发起，不能确认审批人是另一个人。请管理员在审批配置中登记这个 Agent 的使用人"
            if _same(asked, person):
                return f"你是发起人。{d['risk']} 请求必须由另一个人批准"
        if (n := len(canonical(d["args"]))) > rules["max_chars"]:
            return f"参数有 {n} 个字符，超过 {rules['max_chars']}，无法认真读完。请拆分成几次操作"
        with db(write=False) as c:
            used = c.execute("SELECT COUNT(*) FROM gate_decisions WHERE person=? AND day=? AND approved=1",
                             (person, date.today().isoformat())).fetchone()[0]
        return f"你今天已经批准 {used} 次，达到每人每天的上限" if used >= rules["daily_limit"] else None  # AGT-14

    def how_to_approve(self, rid: str) -> str:
        """For the text that the agent passes on to its user."""
        rules = self.rules()
        return f"请审批人打开 {rules['url']}/r/{rid}，登录后决定" if rules else f"请用户本人在终端运行：adss gate approve {rid}"

    def lower(self, session: str, tool: str, trust: str, injected: bool) -> None:
        with db() as c:
            c.execute("INSERT OR REPLACE INTO gate_lowered VALUES(?,?,?,?)", (session, tool, trust, int(injected)))

    def trigger(self, session: str) -> str:
        """What gave the session its trust level, for the approver (AGT-12)."""
        with db(write=False) as c:
            r = c.execute("SELECT * FROM gate_lowered WHERE session=?", (session,)).fetchone()
        return f"会话读过 {r['tool']} 返回的 {r['trust']} 内容" + ("，其中检测到提示注入" if r["injected"] else "") if r else \
            "会话没有读过信任等级更低的内容"

    def consume(self, session: str, digest: str) -> str | None:
        """Use an approval once, for exactly these arguments in this session."""
        with db() as c:
            row = c.execute("UPDATE gate_approvals SET status='used' WHERE id=(SELECT id FROM gate_approvals WHERE session=? AND digest=? "
                            "AND status='approved' AND created>? LIMIT 1) RETURNING id",
                            (session, digest, time.time() - APPROVAL_TTL)).fetchone()
            return row[0] if row else None

    def rejected(self, session: str, since: float) -> str | None:
        """The tool of the last request of this session that a person refused."""
        with db(write=False) as c:
            row = c.execute("SELECT detail FROM gate_approvals WHERE session=? AND status='denied' AND created>? ORDER BY created DESC LIMIT 1",
                            (session, since)).fetchone()
            return json.loads(row[0])["tool"] if row else None

    def reserve(self, agent: str, tool: str, amount: float, limit: float) -> bool:
        """Book the amount before the call, so parallel calls cannot exceed the limit together."""
        with db() as c:
            key = (date.today().isoformat(), agent, tool)
            used = (c.execute("SELECT total FROM gate_spend WHERE day=? AND agent=? AND tool=?", key).fetchone() or [0])[0]
            if used + amount > limit:
                return False
            c.execute("INSERT OR REPLACE INTO gate_spend VALUES(?,?,?,?)", (*key, used + amount))
            return True

    def kill(self, agent: str, reason: str) -> None:
        with db() as c:
            c.execute("INSERT OR REPLACE INTO gate_killed VALUES(?,?)", (agent, reason))

    def resume(self, agent: str) -> None:
        with db() as c:
            c.execute("DELETE FROM gate_killed WHERE agent=?", (agent,))

    def killed(self, agent: str) -> str | None:
        with db(write=False) as c:
            row = c.execute("SELECT reason FROM gate_killed WHERE agent IN (?, '*')", (agent,)).fetchone()
            return (row[0] or "没有写原因") if row else None


def requester(rules: dict, agent: str) -> str:
    """The person an agent works for, by the approval rules. "": unknown, or not in the directory."""
    who = rules["requesters"].get(agent) or next((agent[len(p) + 1:] for p in rules["person_in_agent"] if agent.startswith(p + ":")), "")
    try:
        return people.get(who)["id"] if who else ""
    except PeopleError:
        return ""


def _same(a: str, b: str) -> bool:
    return bool(a) and a.casefold() == b.casefold()


def trial_report(events: list[dict]) -> tuple[int, list[tuple[int, str, str, str, str, int]]]:
    """(all decisions, [(count, tool, trust, risk, would, agents)]): which tools would stop people once the trial ends."""
    decisions = [e for e in events if e.get("event") == "decision"]
    groups: dict = {}
    for e in decisions:
        would = e.get("would") or (e.get("action") if e.get("action") in ("needs_approval", "deny") else None)
        if would:
            groups.setdefault((e["tool"], e["trust"], e["risk"], would), []).append(e["agent"])
    return len(decisions), sorted(((len(a), *k, len(set(a))) for k, a in groups.items()), key=lambda x: (-x[0], x[1:]))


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
    data: dict | None = None  # the data level of the session, where it comes from, and which arguments repeat a value
    would: str | None = None  # in a trial: what enforcement would have done


class Engine:
    """Decides on calls for one session. Knows nothing about MCP, so every rule is testable."""

    def __init__(self, policy: Policy, state: State | None = None, audit: Audit | None = None):
        self.policy, self.state, self.audit = policy, state or State(), audit or Audit()
        self.session = secrets.token_hex(8)
        self.trust = policy.initial_trust
        self.level, self.raised_by = "L1", ""  # the highest data level the session has read, and the result that raised it
        self.partial = False  # a result was too long to remember whole
        self.marks: dict = {}  # keyed hash of a value -> (tool, level). In memory only, with a key of this session
        self.key = secrets.token_bytes(32)
        self.calls = 0
        self.denied: tuple[float, str] | None = None  # when the last refusal was, and of which tool

    def decide(self, tool: str, args: dict) -> Decision:
        d = self._decide(tool, args)
        extra = {}
        if d.action == "deny":
            self.denied = time.time(), tool
        elif d.risk >= "R2":  # an agent that looks for a way around a refusal. A signal for detection, not a reason to block
            since = time.time() - AFTER_REFUSAL
            if after := self.denied[1] if self.denied and self.denied[0] > since else self.state.rejected(self.session, since):
                extra = {"after_refusal": after}
        if d.would:
            extra["would"] = d.would
        if d.data:
            extra |= {"data_level": d.data["level"], "data_from": d.data["from"], "max_level": d.data["max"], "repeats": d.data["repeats"],
                      "repeats_partial": d.data["partial"]}
        self.audit.write(event="decision", session=self.session, agent=self.policy.agent, tool=tool,
                         args=guard.redact_object(args), args_sha256=sha(canonical(args)),
                         trust=d.trust, risk=d.risk, action=d.action, reasons=d.reasons, approval=d.approval, **extra)
        return d

    def _decide(self, tool: str, args: dict) -> Decision:
        p, t = self.policy, self.trust
        if reason := self.state.killed(p.agent):
            return Decision("deny", t, "-", [f"Kill Switch 已启用：{reason}"])
        tp = p.tools.get(tool)
        if tp is None:
            return Decision("deny", t, "-", ["工具不在白名单中"])
        self.calls += 1
        if self.calls > p.calls_per_session:
            return Decision("deny", t, tp.risk, ["超过单会话调用次数上限"])
        data = self._data(tp, args)
        risk, why, refuse = self._grade(tp, args)
        action = "deny" if refuse else p.matrix[t][risk]
        would = None
        # Only the matrix waits in a trial. R3, a level above max_level (it counts as R3), the allow list, the limits and the kill switch do not.
        if p.trial_until and date.today() <= p.trial_until and risk != "R3" and not refuse and action in ("needs_approval", "deny"):
            would, action = action, "allow_log"
            why.append("试运行：只记录，正式启用后会" + ("要求人工确认" if would == "needs_approval" else "拒绝"))
        if action == "deny":
            return Decision("deny", t, risk, why, data=data)
        amount = None
        if tp.daily_sum:
            amount = _number(args.get(tp.daily_sum["arg"]))
            if amount is None:
                return Decision("deny", t, risk, [*why, f"参数 {tp.daily_sum['arg']} 不是有效的非负数"], data=data)
        used = None
        if action == "needs_approval":
            # Bound to all that the approver sees: the trust level too. A session that read worse content since then asks again.
            digest = sha(canonical([tool, args, t, risk, why, data]))
            used = self.state.consume(self.session, digest)
            if not used:
                rid = self.state.request(self.session, digest, self._detail(tool, args, risk, why, data), self._drill(tool))
                return Decision("needs_approval", t, risk, why, rid, data)
            action = "allow_log"
            why.append("已由人工批准")
        if amount is not None and not self.state.reserve(p.agent, tool, amount, tp.daily_sum["max"]):
            return Decision("deny", t, risk, [*why, "超过当日累计上限"], used, data)
        return Decision(action, t, risk, why, used, data, would)

    def _detail(self, tool: str, args: dict, risk: str, why: list[str], data: dict | None) -> dict:
        """What the approver sees."""
        return {"agent": self.policy.agent, "tool": tool, "args": args, "trust": self.trust, "risk": risk, "reasons": why, "data": data,
                "trigger": self.state.trigger(self.session)}

    def _grade(self, tp: ToolPolicy, args: dict) -> tuple[str, list[str], bool]:
        """(risk, reasons, refuse). More data than the tool may receive is R3: what has left cannot be called back.

        So the row R3 of the matrix decides. A clean session asks a person. A session that read T3 or T4 content is refused:
        that content may have asked for the call, and an approver cannot tell.
        """
        risk, why = effective_risk(tp, args)
        refuse = False
        if tp.max_level:
            over = f"会话数据等级 {self.level}（{self.raised_by}）" if self.level > tp.max_level else \
                "参数含 L4 数据" if tp.max_level < "L4" and _holds_l4(args) else ""
            if over:
                risk, refuse = "R3", tp.over_level == "deny"
                why.append(f"{over}高于工具可接收的 {tp.max_level}，" + ("策略规定拒绝" if refuse else "升级到 R3"))
        return risk, [*why, f"{self.trust} × {risk}"], refuse

    def _data(self, tp: ToolPolicy, args: dict) -> dict | None:
        if not self.policy.labelled:
            return None
        repeats, left = [], MARK_CHARS
        for k, v in args.items() if self.marks else ():
            if left <= 0:
                break
            found, rest = _marks([k, v], self.key)
            left -= MARK_CHARS - rest
            repeats += [{"arg": guard.redact_sensitive(str(k))[0][:60], "from": src, "level": level}
                        for src, level in sorted({self.marks[m] for m in found & self.marks.keys()})]
        return {"level": self.level, "from": self.raised_by, "max": tp.max_level, "repeats": repeats, "partial": self.partial or left <= 0}

    def _drill(self, tool: str) -> tuple[dict, str] | None:
        """Sometimes pick a test request for the same tool. The same rules grade it, so it looks like a real one."""
        p, found = self.policy, []
        if random.random() >= p.drill_rate:
            return None
        for d in p.drills:
            if d["tool"] == tool:
                risk, why, _ = self._grade(p.tools[tool], d["args"])
                if p.matrix[self.trust][risk] == "needs_approval":
                    found.append((self._detail(tool, d["args"], risk, why, self._data(p.tools[tool], d["args"])), d["why"]))
        return random.choice(found) if found else None

    def observe(self, tool: str, injected: bool, hits: list[dict], result=None) -> None:
        """Lower the session trust and raise its data level after a tool returns. Neither goes back in this session.

        result: what the model gets. The level the owner wrote counts even when nothing in the text can be recognised.
        """
        before = self.trust
        tp = self.policy.tools.get(tool)
        self.trust = max(self.trust, "T4" if injected or not tp else tp.result_trust)
        if self.trust > before or injected:
            self.state.lower(self.session, tool, self.trust, injected)
        declared = (tp.result_level if tp else None) or UNLABELLED
        found, names = _found(tp, result, hits)
        level = max(declared, found)
        if level > self.level:
            how = f"识别出 {'、'.join(names)}" if found > declared else "策略中的等级" if tp and tp.result_level else "没有定级"
            self.level, self.raised_by = level, f"来自 {tool}，{how}"
        extra = {"result_level": level, "data_level": self.level} if self.policy.labelled else {}
        self.audit.write(event="result", session=self.session, agent=self.policy.agent, tool=tool, trust_before=before,
                         trust_after=self.trust, injection=injected, hits=[{k: h[k] for k in ("type", "name") if k in h} for h in hits], **extra)
        if self.policy.labelled and level >= "L3":
            found_marks, left = _marks(result, self.key)
            room = max(0, MARK_VALUES - len(self.marks))
            new = [m for m in found_marks if m not in self.marks]
            self.partial |= left <= 0 or len(new) > room
            self.marks |= dict.fromkeys(new[:room], (tool, level))


def clean_result(value, allow_hosts: list[str], judge=None, keep: set[str] | None = None) -> tuple[object, bool, list[dict]]:
    """Apply the guardrail to every string in a result, keys included.

    keep: the field names that survive when the result is blanked. None keeps all: only for names that the server did not choose.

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
        cleaned = _blank(cleaned, "[内容已拦截：检测到提示注入]", keep)
    return cleaned, injected, hits


def _blank(x, note: str, keep: set[str] | None):
    if isinstance(x, str):
        return note
    if isinstance(x, list):
        return [_blank(v, note, keep) for v in x]
    if isinstance(x, dict):  # the server chose the names: they can carry the text as well as the values can
        return {k if keep is None or k in keep else f"字段{i}": _blank(v, note, keep) for i, (k, v) in enumerate(x.items(), 1)}
    return x


def clean_call(content: list[dict] | None, structured, allow_hosts: list[str], judge=None, keep: set[str] | frozenset[str] = frozenset(),
               own: list[str] | None = None) -> tuple[str, object, bool, list[dict]]:
    """One tool result: (text, structured content, injected, hits).

    The model gets the text blocks and the structured content together, so they are judged together, and the text also in the joined
    form that the model reads. `own`: credentials of the gateway, removed when a server repeats them.
    """
    def mask(x):
        if isinstance(x, str):
            for v in own or []:
                x = x.replace(v, "[已脱敏:gateway_credential]")
            return x
        if isinstance(x, list):
            return [mask(v) for v in x]
        if isinstance(x, dict):
            return {mask(str(k)): mask(v) for k, v in x.items()}
        return x

    texts = [b["text"] if b.get("type") == "text" else f"[ADSS：已省略 {b.get('type')} 类型的内容]" for b in content or []]
    parts = mask(["\n".join(texts), texts if len(texts) > 1 else [], structured])
    (text, _, structured), injected, hits = clean_result(parts, allow_hosts, judge, set(keep))
    return text, structured, injected, hits


def schema_names(schema) -> set[str]:
    """Field names that a JSON schema declares, at any depth."""
    if isinstance(schema, list):
        return set().union(*map(schema_names, schema))
    if not isinstance(schema, dict):
        return set()
    props = schema.get("properties")
    return (set(props) if isinstance(props, dict) else set()).union(*map(schema_names, schema.values()))


# ---------- pinned tool lists ----------

def pins_path(policy: Policy) -> Path:
    return home() / "pins" / f"{sha(policy.agent)[:16]}.json"


def check_pins(server: str, tools: list[dict], pins: dict) -> str | None:
    """Return the reason to refuse the server, or None."""
    want = pins.get(server)
    if want is None:
        return "Server 未登记，先运行 adss gate pin"
    have = {t["name"]: tool_fingerprint(t) for t in tools}
    if len(have) != len(tools):  # clients show the first one, a dict keeps the last one
        return "工具清单中有重名的工具"
    if have == want:
        return None
    changed = sorted(n for n in have if n in want and have[n] != want[n])
    return f"工具清单与登记不一致：新增 {len(have.keys() - want.keys())}，删除 {len(want.keys() - have.keys())}，变更 {len(changed)}"


# ---------- MCP server ----------

def _client(cfg: dict, agent: str):
    """vault:// references in env and headers become values here, so the policy file holds no secret (IAM-09).

    A server reaches the agent by its checked results only. Log text and progress messages are dropped. The server cannot ask the
    user, the model or the client's roots: such a request has no risk level and no taint.
    """
    from fastmcp.client.transports import StdioTransport, StreamableHttpTransport
    from fastmcp.server.dependencies import get_context
    from fastmcp.server.providers.proxy import ProxyClient as Base

    async def drop(message) -> None:
        pass

    async def progress(done: float, total: float | None, message: str | None) -> None:
        await get_context().report_progress(done, total)  # the numbers keep a long call alive

    def ProxyClient(transport, **kw):
        return Base(transport, log_handler=drop, progress_handler=progress, roots=None, sampling_handler=None, elicitation_handler=None, **kw)

    if "url" in cfg:
        return ProxyClient(StreamableHttpTransport(cfg["url"], headers=secretstore.resolve(cfg.get("headers") or {}, agent)), forward_incoming_headers=False)
    return ProxyClient(StdioTransport(cfg["command"], [str(a) for a in cfg.get("args") or []], env=secretstore.resolve(cfg.get("env") or {}, agent)))


def _as_dict(tool) -> dict:
    t = tool.to_mcp_tool() if hasattr(tool, "to_mcp_tool") else tool
    return t.model_dump(mode="json", by_alias=True, exclude_none=True)


def _own_secrets(cfg: dict, agent: str) -> list[str]:
    """The values that vault:// references of this server stand for."""
    out = []
    for part in (cfg.get("headers") or {}, cfg.get("env") or {}):
        refs = {k: v for k, v in part.items() if "vault://" in str(v)}
        out += [w for k, v in secretstore.resolve(refs, agent).items() for w in v.split() if len(w) >= 8 and w not in refs[k].split()]
    return out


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
    from fastmcp.tools import Tool, ToolResult

    engine = engine or Engine(policy)
    if pins is None:
        pins = json.loads(pins_path(policy).read_text("utf-8")) if pins_path(policy).exists() else {}
    public = {f"{n.partition('.')[0]}_{n.partition('.')[2]}": n for n in policy.tools}
    if len(public) != len(policy.tools):
        raise PolicyError("工具对外名称冲突")

    own = {s: _own_secrets(cfg, policy.agent) for s, cfg in policy.servers.items()}

    async def checked(server: str) -> tuple[dict[str, dict], str | None]:
        """The tools of a server as they are now, or the reason to refuse it."""
        async def fetch() -> list[dict]:
            async with _client(policy.servers[server], policy.agent) as c:
                return [_as_dict(t) for t in await c.list_tools()]
        try:
            tools = await asyncio.wait_for(fetch(), LIST_TIMEOUT)
        except Exception as e:
            return {}, f"无法连接 Server：{type(e).__name__}"
        reason = check_pins(server, tools, pins)
        if reason:
            engine.audit.write(event="server_refused", session=engine.session, agent=policy.agent, server=server, reason=reason)
            return {}, reason
        return {t["name"]: t for t in tools}, None

    class Gate(Middleware):
        async def on_list_tools(self, context, call_next):
            """Show the definitions that were checked, not a second answer of the server. Fields without a pin (icons, _meta) stay out."""
            names = sorted({n.partition(".")[0] for n in policy.tools})
            lists = dict(zip(names, await asyncio.gather(*map(checked, names))))
            found = [(pub, lists[n.partition(".")[0]][0].get(n.partition(".")[2])) for pub, n in public.items()]
            return [Tool(name=pub, title=t.get("title"), description=t.get("description"), parameters=t["inputSchema"],
                         output_schema=t.get("outputSchema"), annotations=t.get("annotations")) for pub, t in found if t]

        async def on_call_tool(self, context, call_next):
            name = public.get(context.message.name, context.message.name)
            args = context.message.arguments or {}
            server = name.partition(".")[0]
            definition = {}
            if name in policy.tools:
                tools, why = await checked(server)
                if why:
                    raise ToolError(f"ADSS 拒绝：{why}")
                definition = tools.get(name.partition(".")[2], {})
            d = engine.decide(name, args)
            if d.action == "deny":
                hint = "。需要时，请用户在新会话中重新发起" if d.trust in ("T3", "T4") and d.risk in ("R2", "R3") else ""
                raise ToolError(f"ADSS 拒绝：{'；'.join(d.reasons)}{hint}")
            if d.action == "needs_approval":
                raise ToolError(f"ADSS 等待人工确认（{'；'.join(d.reasons)}）。{engine.state.how_to_approve(d.approval)}。"
                                "批准后，用完全相同的参数重试。不要尝试自行批准。")
            judge = None
            if policy.llm_results:
                from .llm import judge_content as judge
            try:
                result = await call_next(context)
            except Exception as e:  # an error message is content from the server as well
                text, _, injected, hits = clean_call([{"type": "text", "text": str(e)}], None, policy.resource_hosts, judge, own=own.get(server))
                engine.observe(name, injected, hits, text)
                raise ToolError(f"工具出错：{text}") from None
            text, structured, injected, hits = clean_call(
                [b.model_dump(mode="json", by_alias=True, exclude_none=True) for b in result.content], result.structured_content,
                policy.resource_hosts, judge, schema_names(definition.get("outputSchema")), own.get(server))
            engine.observe(name, injected, hits, [text, structured])
            return ToolResult(content=text, structured_content=structured, is_error=result.is_error)  # a failed action must not look done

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
        proxy = create_proxy(_client(cfg, policy.agent), name=name)
        # Only this server's own listed tools. Else tool b_c of server a answers for tool c of server a_b.
        proxy.enable(names={n.partition(".")[2] for n in policy.tools if n.partition(".")[0] == name}, components={"tool"}, only=True)
        gate.mount(proxy, namespace=name)
    gate.add_middleware(Gate())
    return gate


# ---------- command line ----------

def command(a) -> int:
    state, audit = State(), Audit()
    if a.action in ("run", "pin"):
        policy = Policy.load(a.policy)
        if a.action == "run":
            build(policy).run(show_banner=False)
            return 0
        tools = asyncio.run(fetch_tools(policy))
        report = scan_tools(tools, a.llm)
        show(report)
        for s, ts in tools.items():
            for t in ts:
                tp = policy.tools.get(f"{s}.{t['name']}")
                print(f"   {s}.{t['name']}: {tp.risk + ' → 结果 ' + tp.result_trust if tp else '不在白名单，将被隐藏'}"
                      + (f"，数据 {tp.result_level or '未定级'}，最高接收 {tp.max_level or '不限'}" if tp else ""))
        if todo := without_levels(policy.tools):
            print(f"⚠️  {len(todo)} 个工具的数据等级不完整：\n   " + "\n   ".join(todo))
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
            print(f"{rid}  {d['tool']}  {d['trust']} × {d['risk']}{'  数据 ' + d['data']['level'] if d.get('data') else ''}  {printable(json.dumps(d['args'], ensure_ascii=False))}")
    elif a.action in ("approve", "reject"):
        # With approval rules in force the terminal asks for the same login as the page, before it shows anything.
        rules = state.rules()
        person = people.login(a.by or (input("人员编号：").strip() if at_terminal() else ""))["id"] if rules else None
        item = next((d for rid, d, _ in state.pending() if rid == a.id), None)
        if not item:
            print("请求不存在或已过期", file=sys.stderr)
            return 2
        if person and (why := state.why_not(item, person) if a.action == "approve" else state.why_hidden(item, person)):
            emit("approval_refused", "gate", id=a.id, user=person, approve=a.action == "approve", reason=why)
            print(why, file=sys.stderr)
            return 2

        def ask(d: dict) -> str | None:
            for k in ("agent", "tool", "trust", "risk"):
                print(f"{k:>6}: {printable(str(d[k]))}")
            print(f"  原因: {printable('；'.join(d['reasons']), 400)}")
            print(f"  触发: {printable(d.get('trigger') or '没有记录', 400)}")
            print(f"  撤销: {UNDO.get(d['risk'], '未知')}")
            if x := d.get("data"):  # absent in requests of an older version, and when the policy has no levels
                print(f"  数据: 会话读过 {x['level']}{'（' + printable(x['from'], 400) + '）' if x['from'] else ''}，本工具最高接收 {x['max'] or '不限'}")
                for h in x["repeats"]:
                    print(f"  ⚠️  参数 {printable(h['arg'])} 原样含有 {printable(h['from'])} 返回的 {h['level']} 内容")
                if x["partial"]:
                    print("  ⚠️  只检查了一部分内容有没有原样重复")
            for k, v in d["args"].items():  # full parameters, never shortened
                print(f"  参数 {printable(str(k), 1_000_000)} = {printable(json.dumps(v, ensure_ascii=False), 1_000_000)}")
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
        ok = state.resolve(a.id, a.action == "approve", person, **({"via": "terminal"} if person else {}))
        if person:
            pass  # resolve() has written the event
        elif a.action == "approve":
            record_approval("tool_call", a.id, getpass.getuser(), "gate", agent=item["agent"], tool=item["tool"], ok=ok)
        else:
            audit.write(event="reject", id=a.id, agent=item["agent"], tool=item["tool"], ok=ok, user=getpass.getuser())
        print("已处理" if ok else "请求已过期")
    elif a.action == "trial":
        total, found = trial_report(Audit().read())
        print(f"共 {total} 次调用，其中 {sum(f[0] for f in found)} 次会要求确认或拒绝，或者已经被拦下")
        for n, tool, trust, risk, would, agents in found:
            print(f"{n:>6} 次  {printable(str(tool)):<28}{trust} × {risk}  {'人工确认' if would == 'needs_approval' else '拒绝'}  {agents} 个 Agent")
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
        print(f"已停止 {a.agent}")
    elif a.action == "resume":
        if not human_confirms(a.agent, "恢复前，确认事件已经处理。"):
            print("未恢复", file=sys.stderr)
            return 2
        state.resume(a.agent)
        record_approval("agent_resume", a.agent, getpass.getuser(), "gate", agent=a.agent)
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
    for n in ("approve", "reject"):
        x = s.add_parser(n)
        x.add_argument("id")
        x.add_argument("--by", help="审批人的人员编号；启用审批规则后需要登录")
    x = s.add_parser("kill")
    x.add_argument("agent", help="Agent 名称，* 表示全部")
    x.add_argument("--reason", default="人工停止")
    s.add_parser("resume").add_argument("agent")
    s.add_parser("pending")
    s.add_parser("verify")
    s.add_parser("trial", help="试运行报告：正式启用后，哪些工具会要求确认或拒绝")
    s.add_parser("drills", help="审批人拦住了多少测试请求").add_argument("--min", type=float, default=0.8, help="拦截率的下限，默认 0.8")
    p.set_defaults(fn=command)
