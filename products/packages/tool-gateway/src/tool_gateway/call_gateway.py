"""K07 MCP policy gateway: T x R matrix, taint tracking of trust and of data level, approvals, trial period, test requests for approvers, budgets, pinned tools, kill switch, audit log."""
from __future__ import annotations

import asyncio
import getpass
import json
import random
import secrets
import sqlite3
import sys
import time
from contextlib import closing
from dataclasses import asdict, dataclass
from itertools import islice
from pathlib import Path

from human_approval import reviewers
from execution_control import agent_stop
from execution_control.agent_stop import Stopped, covers
from inspection_runtime import state_files
from inspection_runtime.cli_support import llm_option
from inspection_runtime.data_types import Verdict, home, printable
from inspection_runtime.state_store import Audit, broken_text, canonical, db, emit, sha, start_audit_again, today
from inspection_runtime.statistics import catch_rate
from security_policies import generated_code_inspection
from security_policies.redaction import redact_object, redact_sensitive
from security_policies.tool_call_policy import NO_STORE, UNLABELLED, Policy, PolicyError, ToolPolicy, UNRESOLVED, fixed_risk, holds_l4, number, references, without_levels, writes_something
from . import approval_sessions, data_levels
from .other_tools import components, vault
from .result_cleaning import clean_call, schema_names

APPROVAL_TTL = 30 * 60
AFTER_REFUSAL = 10 * 60  # an action with side effects this soon after a refusal is marked in the audit log
LIST_TIMEOUT = 30  # seconds. One server that never answers must not take the tools of the others away
MIN_DRILLS = 10  # fewer answers give no verdict on the approvers
UNDO = {"R0": "只读，没有需要撤销的内容", "R1": "读取机密数据或写入隔离环境，读出的内容不能收回", "R2": "有外部副作用，可以撤销",
        "R3": "不可逆或高影响，不能撤销"}  # chapter 01, section 4.2


class ApprovalError(PolicyError):
    """This person may not decide on this request."""


# ---------- state ----------

# A test request lives in gate_drills and never in gate_approvals, the only table that consume() reads. So it can never run.
SCHEMA = """CREATE TABLE IF NOT EXISTS gate_approvals(id TEXT PRIMARY KEY, session TEXT, digest TEXT, detail TEXT, created REAL, status TEXT,
 UNIQUE(session, digest, created));
CREATE TABLE IF NOT EXISTS gate_spend(day TEXT, agent TEXT, tool TEXT, total REAL, PRIMARY KEY(day, agent, tool));
CREATE TABLE IF NOT EXISTS gate_drills(id TEXT PRIMARY KEY, detail TEXT, why TEXT, outcome TEXT);
CREATE TABLE IF NOT EXISTS gate_sources(kind TEXT, name TEXT, trust TEXT, detail TEXT, PRIMARY KEY(kind, name));
CREATE TABLE IF NOT EXISTS gate_repeats(approval TEXT PRIMARY KEY, agent TEXT, until REAL, left INTEGER);
CREATE TABLE IF NOT EXISTS gate_lowered(session TEXT PRIMARY KEY, tool TEXT, trust TEXT, injected INTEGER);
CREATE TABLE IF NOT EXISTS gate_decisions(id TEXT PRIMARY KEY, person TEXT, approved INTEGER, day TEXT, at REAL);
CREATE TABLE IF NOT EXISTS gate_rules(one INTEGER PRIMARY KEY CHECK(one=1), rules TEXT, person TEXT, at REAL);"""
OLD_TABLES = {  # gate.db of earlier versions: table -> how one row goes into the shared database
    "approvals": "INSERT OR IGNORE INTO gate_approvals VALUES(:id, :session, :digest, :detail, :created, :status)",
    "spend": "INSERT INTO gate_spend VALUES(:day, :agent, :tool, :total) ON CONFLICT DO UPDATE SET total=MAX(total, excluded.total)",
    "drills": "INSERT OR IGNORE INTO gate_drills VALUES(:id, :detail, :why, :outcome)",
}


def import_old_state() -> None:
    """Move the rows of gate.db into adss.db; agent_stop moved the stopped agents before. gate.db stays locked until adss.db has the rows. Only then the
    old tables go. After a crash in between, the import runs again and changes nothing."""
    path = home() / "gate.db"
    if not path.exists():
        return
    with closing(sqlite3.connect(path, timeout=10, isolation_level=None)) as old:
        old.row_factory = sqlite3.Row
        waiting = lambda: {r[0] for r in old.execute("SELECT name FROM sqlite_master WHERE type='table'")} & set(OLD_TABLES)
        if not waiting():
            return
        old.execute("BEGIN EXCLUSIVE")
        found = waiting()  # another process may have moved the rows while this one waited for the lock
        with db(SCHEMA) as c:
            for t in found:
                c.executemany(OLD_TABLES[t], [dict(r) for r in old.execute(f"SELECT * FROM {t}")])
        for t in found:
            old.execute(f"DROP TABLE {t}")
        old.execute("COMMIT")


class State(agent_stop.StopControl):
    """Approvals, daily budgets and the levels of sources, together with the stop switch: a request reads the switch in its own transaction."""

    def __init__(self):
        super().__init__()
        import_old_state()
        with db(write=False) as c:
            ready = c.execute("SELECT 1 FROM sqlite_master WHERE name='gate_rules'").fetchone()  # the newest table
        if not ready:
            with db(SCHEMA):
                pass

    def _void(self, rid: str, detail: dict) -> bool:
        """A request from before the latest stop of its agent is void for good, also after the agent runs again."""
        return self.before_a_stop("request", rid, str(detail.get("agent", "")))

    def _valid(self, c, where: str, args: tuple, order: str = "") -> list[tuple[str, dict, float]]:
        """(id, detail, time) of the requests that the condition finds and that no stop made void."""
        found = [(r["id"], json.loads(r["detail"]), r["created"]) for r in c.execute(f"SELECT id, detail, created FROM gate_approvals WHERE {where} {order}", args).fetchall()]
        return [x for x in found if not self._void(x[0], x[1])]

    def request(self, session: str, digest: str, detail: dict, drill: tuple[dict, str] | None = None) -> str:
        """`drill` is (detail, why). The approver sees it first when they open this request. Raises Stopped: the switch is read in the same transaction."""
        with db() as c:
            self.refuse_stopped(str(detail.get("agent", "")))
            if open_ := self._valid(c, "session=? AND digest=? AND status='pending' AND created>?", (session, digest, time.time() - APPROVAL_TTL)):
                return open_[0][0]
            rid = secrets.token_hex(4)
            c.execute("INSERT INTO gate_approvals VALUES(?,?,?,?,?,'pending')", (rid, session, digest, canonical(detail), time.time()))
            self.number("request", rid)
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
            return self._valid(c, "status='pending' AND created>?", (time.time() - APPROVAL_TTL,), "ORDER BY created")

    def resolve(self, rid: str, approved: bool, by: str, page: str = "", **seen) -> bool:
        """False: the request is gone. Without approval rules, to refuse needs nobody's leave, to approve does, and the caller writes the event.

        With approval rules in force `by` has logged in, at this terminal or on the approval page (`page`: the number of that session). What they may do is checked
        here, in the transaction that makes the change. The event comes before the commit: no approval without a name in the log. `seen`: how they decided."""
        try:
            with db() as c:
                rules = self.rules()
                if page:
                    approval_sessions.require(page, by, "审批工具调用")
                    if rules is None:
                        raise ApprovalError("审批规则没有启用")
                elif rules is not None:
                    reviewers.require(by, "审批工具调用")
                elif approved:
                    reviewers.require_here(by, "批准工具调用")
                if not (found := self._valid(c, "id=? AND status='pending' AND created>?", (rid, time.time() - APPROVAL_TTL))):
                    return False
                d = found[0][1]
                if rules and (why := self.why_not(d, by) if approved else self.why_hidden(d, by)):
                    raise ApprovalError(why)
                c.execute("UPDATE gate_approvals SET status=?, created=? WHERE id=?", ("approved" if approved else "denied", time.time(), rid))
                if rules:
                    c.execute("INSERT INTO gate_decisions VALUES(?,?,?,?,?)", (rid, by, int(approved), today().isoformat(), time.time()))
                    info = {"agent": d["agent"], "tool": d["tool"], "risk": d["risk"], "args_sha256": sha(canonical(d["args"])),
                            "requester": requester(rules, d["agent"]), "ok": True, **seen}
                    if approved:
                        reviewers.record_approval("tool_call", rid, by, "gate", **info)
                    else:
                        emit("reject", "gate", id=rid, user=by, **info)
                return True
        except (ApprovalError, reviewers.PeopleError) as e:
            if isinstance(e, ApprovalError) or self.rules() is not None:
                emit("approval_refused", "gate", id=rid, user=by, approve=approved, reason=str(e))
            raise

    def rules(self) -> dict | None:
        """The approval rules in force (approval_page.py). They are stored beside the requests, so the page and the terminal cannot differ."""
        with db(write=False) as c:
            row = c.execute("SELECT rules FROM gate_rules").fetchone()
            return json.loads(row[0]) if row else None

    def set_rules(self, rules: dict | None, by: str) -> None:
        """What was approved under other rules and not used yet is void."""
        reviewers.require(by, "改变审批规则", "admin", "security")
        with db() as c:
            c.execute("DELETE FROM gate_rules")
            if rules is not None:
                c.execute("INSERT INTO gate_rules VALUES(1,?,?,?)", (canonical(rules), by, time.time()))
            c.execute("UPDATE gate_approvals SET status='void' WHERE status='approved'")
            c.execute("DELETE FROM gate_repeats")
            emit("approval_rules", "gate", user=by, active=rules is not None, rules_sha256=sha(canonical(rules)))

    def why_hidden(self, d: dict, person: str) -> str | None:
        """Why this person may not read or refuse a request. The arguments can hold confidential data."""
        rules = self.rules() or {}
        try:
            role = reviewers.get(person)["role"]
        except reviewers.PeopleError as e:
            return str(e)
        if role in rules.get("approve", {}).get(d.get("risk"), {}).get("roles", []) or _same(requester(rules, d.get("agent", "")), person):
            return None
        return f"你的角色（{role}）不能审批 {d.get('risk')} 请求"

    def why_not(self, d: dict, person: str) -> str | None:
        """Why this person may not approve this request now. None: they may. Whatever the rules do not name is not allowed."""
        if why := self.why_hidden(d, person):
            return why
        rules = self.rules() or {"approve": {}, "requesters": {}, "person_in_agent": []}
        rule, role, asked = rules["approve"].get(d["risk"]), reviewers.get(person)["role"], requester(rules, d["agent"])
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
            used = c.execute("SELECT COUNT(*) FROM gate_decisions WHERE person=? AND day=? AND approved=1", (person, today().isoformat())).fetchone()[0]
        return f"你今天已经批准 {used} 次，达到每人每天的上限" if used >= rules["daily_limit"] else None  # AGT-14

    def how_to_approve(self, rid: str) -> str:
        """For the text that the agent passes on to its user."""
        rules = self.rules()
        return f"请审批人打开 {rules['url']}/r/{rid}，登录后决定" if rules else f"请用户本人在终端运行：tool-gateway policy approve {rid}"

    def lower(self, session: str, tool: str, trust: str, injected: bool) -> None:
        """Remember what lowered the trust level of a session. The level itself is in the engine."""
        with db() as c:
            c.execute("INSERT OR REPLACE INTO gate_lowered VALUES(?,?,?,?)", (session, tool, trust, int(injected)))

    def trigger(self, session: str, trust: str = "", task: str | None = None) -> str:
        """What gave the session its trust level, for the approver (AGT-12). In a task, another session can have read what lowered it."""
        with db(write=False) as c:
            r = c.execute("SELECT * FROM gate_lowered WHERE session=?", (session,)).fetchone()
        own = f"会话读过 {r['tool']} 返回的 {r['trust']} 内容" + ("，其中检测到提示注入" if r["injected"] else "") if r else ""
        other = f"任务 {task} 的其他会话或来源任务读过 {trust} 的内容" if task is not None and trust > (r["trust"] if r else "T1") else ""
        return "；".join(x for x in (own, other) if x) or "会话没有读过信任等级更低的内容"

    def rejected(self, session: str, since: float) -> str | None:
        """The tool of the last request of this session that a person refused. What a stop closed is not such a refusal."""
        with db(write=False) as c:
            found = self._valid(c, "session=? AND status='denied' AND created>?", (session, since), "ORDER BY created DESC")
            return found[0][1]["tool"] if found else None

    def consume(self, session: str, digest: str, agent: str) -> str | None:
        """Use an approval once, for exactly what the digest covers, in this session. Raises Stopped."""
        with db() as c:
            self.refuse_stopped(agent)
            found = self._valid(c, "session=? AND digest=? AND status='approved' AND created>?", (session, digest, time.time() - APPROVAL_TTL))
            if found:
                c.execute("UPDATE gate_approvals SET status='used' WHERE id=?", (found[0][0],))
            return found[0][0] if found else None

    def asked(self, session: str, digest: str) -> bool:
        """This session already asked for exactly this, and the answer is open or not used yet."""
        with db(write=False) as c:
            return bool(self._valid(c, "session=? AND digest=? AND status IN ('pending','approved') AND created>?", (session, digest, time.time() - APPROVAL_TTL)))

    # One approval may also cover the same call again for a short time (AGT-14). Only the digest that the person approved counts, in the same session.

    def allow_repeats(self, rid: str, agent: str, minutes: float, uses: int) -> None:
        with db() as c:
            c.execute("INSERT OR REPLACE INTO gate_repeats VALUES(?,?,?,?)", (rid, agent, time.time() + minutes * 60, uses))

    def repeat(self, session: str, digest: str, agent: str) -> str | None:
        """Use one repeat. Returns the approval that covers it. Raises Stopped."""
        with db() as c:
            self.refuse_stopped(agent)
            found = self._valid(c, "session=? AND digest=? AND status='used' AND id IN (SELECT approval FROM gate_repeats WHERE left>0 AND until>?)", (session, digest, time.time()))
            if found:
                c.execute("UPDATE gate_repeats SET left=left-1 WHERE approval=?", (found[0][0],))
            return found[0][0] if found else None

    def end_repeats(self, agent: str, but: str | None) -> None:
        """The agent changed something else, so the approver has not seen the state that a repeat would start from."""
        with db() as c:
            c.execute("DELETE FROM gate_repeats WHERE agent=? AND approval IS NOT ?", (agent, but))

    def room(self, agent: str, tool: str, amount: float, limit: float) -> bool:
        """Would the amount still fit today? Books nothing: reserve() decides."""
        with db(write=False) as c:
            r = c.execute("SELECT total FROM gate_spend WHERE day=? AND agent=? AND tool=?", (today().isoformat(), agent, tool)).fetchone()
        return (r[0] if r else 0) + amount <= limit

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

    def start_task(self, task: str, by: str, source: str | None = None, checked: str = "") -> str:
        """Register a business task and return its level. A task that continues or uses `source` keeps the level of `source`: a new number, a
        new session or a new format proves nothing. Only a person who names in `checked` the independent source against which the object, the
        action and the final parameters were checked gives a new authorisation, and that one is T1. `by`: a person here, never an agent."""
        reviewers.require_here(by, "登记任务")
        if checked and not checked.strip() or checked and source is None:
            raise PolicyError("新授权需要两项：它代替哪个任务，以及核对用的独立来源")
        person = by if checked else ""
        with db() as c:
            if not task.strip() or self.source_trust("task", task):
                raise PolicyError("任务编号为空，或者已经登记")
            trust = "T1" if source is None or person else max("T1", self.source_trust("task", source) or "T4")
            c.execute("INSERT INTO gate_sources VALUES('task',?,?,?)", (task, trust, canonical({"source": source, "person": person, "checked": checked, "by": by})))
        return trust

    def empty_store(self, name: str, by: str) -> None:
        """A person confirmed that the store is empty. From here on, its level is the lowest level that was written."""
        reviewers.require_here(by, "登记空的存储")
        with db() as c:
            c.execute("INSERT OR REPLACE INTO gate_sources VALUES('store',?,'T0','')", (name,))

    def kill(self, agent: str, reason: str, case: str = "") -> None:
        with db():
            super().kill(agent, reason, case)
            self._close_queue(agent)

    def stop_effect(self, agent: str) -> dict:
        with db():
            if self.killed(agent):
                self._close_queue(agent)
            return super().stop_effect(agent)

    def _close_queue(self, agent: str) -> None:
        """Requests that wait for a person, and approvals not yet used, are closed. A stop that did not come through this class leaves them as they are:
        _void() knows them by their number."""
        with db() as c:
            for r in c.execute("SELECT id, detail FROM gate_approvals WHERE status IN ('pending','approved')").fetchall():
                if covers(agent, str(json.loads(r["detail"]).get("agent", ""))):
                    c.execute("UPDATE gate_approvals SET status='denied' WHERE id=?", (r["id"],))


def requester(rules: dict, agent: str) -> str:
    """The person an agent works for, by the approval rules. "": unknown, or not in the directory."""
    who = rules["requesters"].get(agent) or next((agent[len(p) + 1:] for p in rules["person_in_agent"] if agent.startswith(p + ":")), "")
    try:
        return reviewers.get(who)["id"] if who else ""
    except reviewers.PeopleError:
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

    def __init__(self, policy: Policy, state: State | None = None, audit: Audit | None = None, task: str | None = None):
        """`task`: the business task that this session belongs to. The level of the task goes along into every session."""
        self.policy, self.state, self.audit, self.task = policy, state or State(), audit or Audit(), task
        self.session = secrets.token_hex(8)
        self.trust = policy.initial_trust
        self.level, self.raised_by = "L1", ""  # the highest data level the session has read, and the result that raised it
        self.partial = False  # a result was too long to remember whole
        self.marks: dict = {}  # keyed hash of a value -> (tool, level). In memory only, with a key of this session
        self.key = secrets.token_bytes(32)
        self.calls = 0
        self.denied: tuple[float, str] | None = None  # when the last refusal was, and of which tool
        self.registered: dict[str, str] = {}  # tool -> fingerprint of the registration that the call was checked with
        if task is not None:
            if not self.state.source_trust("task", task):
                raise PolicyError(f"任务没有登记：{printable(task)}。先用 tool-gateway policy task <任务编号> 登记")
            self._sync()

    def _sync(self) -> None:
        """Another session of the same task may have read something worse in the meantime, and the other way round."""
        if self.task is not None:
            self.state.lower_source("task", self.task, self.trust)
            self.trust = max(self.trust, self.state.source_trust("task", self.task) or "T4")

    def decide(self, tool: str, args: dict, versions: dict[str, str] | None = None) -> Decision:
        """`versions`: argument -> what it leads to now, a commit or a digest, for the arguments that are references. An approval holds for these versions."""
        self._sync()
        d = self._decide(tool, args, versions or {})
        tp = self.policy.tools.get(tool)
        if d.action in ("allow", "allow_log") and tp.store not in (None, NO_STORE) and (writes_something(tp) or tp.writes is None):
            self.state.lower_source("store", tp.store, self.trust)  # before the write, so that a crash cannot lose it
        if d.action in ("allow", "allow_log") and tp.writes is not False and d.risk >= "R1":
            self.state.end_repeats(self.policy.agent, d.approval)
        extra = {}
        if d.action == "deny":
            self.denied = time.time(), tool
        elif d.risk >= "R2":  # an agent that looks for a way around a refusal. A signal for detection, not a reason to block
            since = time.time() - AFTER_REFUSAL
            if after := self.denied[1] if self.denied and self.denied[0] > since else self.state.rejected(self.session, since):
                extra["after_refusal"] = after
        if d.would:
            extra["would"] = d.would
        if d.data:
            extra |= {"data_level": d.data["level"], "data_from": d.data["from"], "max_level": d.data["max"], "repeats": d.data["repeats"], "repeats_partial": d.data["partial"]}
        self.audit.write(event="decision", session=self.session, **({"task": self.task} if self.task is not None else {}), agent=self.policy.agent, tool=tool,
                         args=redact_object(args), args_sha256=sha(canonical(args)),
                         trust=d.trust, risk=d.risk, action=d.action, reasons=d.reasons, approval=d.approval, **extra)
        return d

    def _decide(self, tool: str, args: dict, versions: dict[str, str]) -> Decision:
        p, t = self.policy, self.trust
        stopped = lambda reason: Decision("deny", t, "-", [f"Kill Switch 已启用：{reason}"])
        if reason := self.state.killed(p.agent):
            return stopped(reason)
        tp = p.tools.get(tool)
        if tp is None:
            return Decision("deny", t, "-", ["工具不在白名单中"])
        data = self._data(tp, args)
        risk, why, refuse = self.grade(tool, args)
        action, would = "deny" if refuse else p.matrix[t][risk], None
        # Only the matrix waits in a trial. R3, a level above max_level (it counts as R3), a payment address, the allow list, the limits and the stop switch do not.
        if p.trial and risk != "R3" and not refuse and action in ("needs_approval", "deny"):
            would, action = action, "allow_log"
            why.append("试运行：只记录，正式启用后会" + ("要求人工确认" if would == "needs_approval" else "拒绝"))
        if action != "deny" and (warning := generated_code_inspection.address_warning("\n".join(generated_code_inspection.strings(args)))):
            why.append(warning)
            action = "needs_approval"
        # Everything that the person decided on: the arguments, all levels, the registered tool, and the policy that led to them. After a change of one of them they are asked again.
        digest = sha(canonical([tool, args, t, risk, asdict(p) | {"trial_until": str(p.trial_until or "")}, self.registered.get(tool, ""), versions, data]))
        if action != "needs_approval" or not self.state.asked(self.session, digest):  # one operation counts once: to ask again, or to run what was approved, is the same one
            self.calls += 1
            if self.calls > p.calls_per_session:
                return Decision("deny", t, tp.risk, ["超过单会话调用次数上限"], data=data)
        why.append(f"{t} × {risk}")
        if action == "deny":
            return Decision("deny", t, risk, why, data=data)
        amount = None
        if tp.daily_sum:
            amount = number(args.get(tp.daily_sum["arg"]))
            if amount is None:
                return Decision("deny", t, risk, [*why, f"参数 {tp.daily_sum['arg']} 不是有效的非负数"], data=data)
            if not self.state.room(p.agent, tool, amount, tp.daily_sum["max"]):  # before anybody is asked: an approval cannot raise the limit
                return Decision("deny", t, risk, [*why, "超过当日累计上限", *(["没有提交审批，批准不能增加额度"] if action == "needs_approval" else [])], data=data)
        used = None
        if action == "needs_approval":
            again = self._repeats(tp, risk, args, versions)
            try:
                if used := self.state.consume(self.session, digest, p.agent):
                    why.append("已由人工批准")
                    if again:
                        self.state.allow_repeats(used, p.agent, again["minutes"], again["uses"])
                elif again and (used := self.state.repeat(self.session, digest, p.agent)):
                    why.append("沿用批准：操作、引用的版本、等级、登记和策略都没有变化")
                else:
                    rid = self.state.request(self.session, digest, self._detail(tool, args, risk, why, data, again, versions), self._drill(tool))
                    return Decision("needs_approval", t, risk, why, rid, data)
            except Stopped as e:  # between the first look at the switch and this one
                return stopped(e)
            action = "allow_log"
        if amount is not None and not self.state.reserve(p.agent, tool, amount, tp.daily_sum["max"]):
            return Decision("deny", t, risk, [*why, "超过当日累计上限"], used, data)
        return Decision(action, t, risk, why, used, data, would)

    def _detail(self, tool: str, args: dict, risk: str, why: list[str], data: dict | None, again: dict | None, versions: dict[str, str]) -> dict:
        """What the approver sees."""
        return {"agent": self.policy.agent, "tool": tool, "args": args, "trust": self.trust, "risk": risk, "reasons": why, "repeats": again, "versions": versions, "data": data,
                "trigger": self.state.trigger(self.session, self.trust if self.trust > self.policy.initial_trust else "", self.task)}

    def grade(self, tool: str, args: dict) -> tuple[str, list[str], bool]:
        """(risk, reasons, refuse). More data than the tool may receive is R3: what has left cannot be called back.

        So the row R3 of the matrix decides. A clean session asks a person. A session that read T3 or T4 content is refused:
        that content may have asked for the call, and an approver cannot tell.
        """
        tp, refuse = self.policy.tools[tool], False
        risk, why = self.policy.risk(tool, args)
        if tp.max_level:
            over = f"会话数据等级 {self.level}（{self.raised_by}）" if self.level > tp.max_level else "参数含 L4 数据" if tp.max_level < "L4" and holds_l4(args) else ""
            if over:
                risk, refuse = "R3", tp.over_level == "deny"
                why = [*why, f"{over}高于工具可接收的 {tp.max_level}，" + ("策略规定拒绝" if refuse else "升级到 R3")]
        return risk, why, refuse

    def _data(self, tp: ToolPolicy, args: dict) -> dict | None:
        if not self.policy.labelled:
            return None
        repeats, left = [], data_levels.MARK_CHARS
        for k, v in args.items() if self.marks else ():
            if left <= 0:
                break
            found, rest = data_levels.marks([k, v], self.key)
            left -= data_levels.MARK_CHARS - rest
            repeats += [{"arg": redact_sensitive(str(k))[0][:60], "from": src, "level": level} for src, level in sorted({self.marks[m] for m in found & self.marks.keys()})]
        return {"level": self.level, "from": self.raised_by, "max": tp.max_level, "repeats": repeats, "partial": self.partial or left <= 0}

    def _repeats(self, tp: ToolPolicy, risk: str, args: dict, versions: dict[str, str]) -> dict | None:
        """What one approval covers besides this call. R3 is confirmed every time (AGT-14), and so is a call with an argument whose content may have
        changed under the same name: nobody could tell the version."""
        if references(tp, args).keys() - versions.keys():
            return None
        p = self.policy
        return {"minutes": p.repeat_minutes, "uses": p.repeat_uses} if tp.repeatable and risk < "R3" and p.repeat_uses and p.repeat_minutes else None

    def _drill(self, tool: str) -> tuple[dict, str] | None:
        """Sometimes pick a test request for the same tool. The same rules grade it, so it looks like a real one."""
        p, found = self.policy, []
        if random.random() >= p.drill_rate:
            return None
        for d in p.drills:
            if d["tool"] == tool:
                risk, why, refuse = self.grade(tool, d["args"])
                if not refuse and p.matrix[self.trust][risk] == "needs_approval":
                    tp, versions = p.tools[tool], {k: "-" for k in references(p.tools[tool], d["args"])}
                    found.append((self._detail(tool, d["args"], risk, [*why, f"{self.trust} × {risk}"], self._data(tp, d["args"]), self._repeats(tp, risk, d["args"], versions), versions), d["why"]))
        return random.choice(found) if found else None

    def observe(self, tool: str, injected: bool, hits: list[dict], result=None, blocks=None) -> None:
        """Lower the trust and raise the data level after a tool returns. Neither goes back in this session, and the trust never in the task.

        result: what the model gets. The level the owner wrote counts even when nothing in the text can be recognised.
        blocks: the same as the server sent it, part by part, when `result` joins the parts. The names of fields are still in it."""
        before = self.trust
        tp = self.policy.tools.get(tool)
        self.trust = max(self.trust, "T4" if injected or not tp or has_text(result if blocks is None else blocks, tp.free_text) else self._result_trust(tp))
        if self.trust > before or injected:
            self.state.lower(self.session, tool, self.trust, injected)
        self._sync()
        declared = (tp.result_level if tp else None) or UNLABELLED
        found, names = data_levels.found(tp, result, hits)
        level = max(declared, found)
        if level > self.level:
            how = f"识别出 {'、'.join(names)}" if found > declared else "策略中的等级" if tp and tp.result_level else "没有定级"
            self.level, self.raised_by = level, f"来自 {tool}，{how}"
        extra = {"result_level": level, "data_level": self.level} if self.policy.labelled else {}
        self.audit.write(event="result", session=self.session, agent=self.policy.agent, tool=tool, trust_before=before,
                         trust_after=self.trust, injection=injected, hits=[{k: h[k] for k in ("type", "name") if k in h} for h in hits], **extra)
        if self.policy.labelled and level >= "L3":
            seen, left = data_levels.marks(result, self.key)
            room = max(0, data_levels.MARK_VALUES - len(self.marks))
            new = [m for m in seen if m not in self.marks]
            self.partial |= left <= 0 or len(new) > room
            self.marks |= dict.fromkeys(new[:room], (tool, level))

    def _result_trust(self, tp: ToolPolicy) -> str:
        """The declared level is a limit. A summary or a memory cannot be better than what was written into its store."""
        if tp.store is None:
            return "T4"  # nobody said whether agents write to what this tool reads
        return tp.result_trust if tp.store == NO_STORE else max(tp.result_trust, self.state.source_trust("store", tp.store) or "T4")


def has_text(result, names: list[str]) -> bool:
    """Whether a result holds one of these fields with something in it, at any depth, also in JSON that came as text."""
    if not names:
        return False
    if isinstance(result, dict):
        return any(k in names and v not in (None, "", [], {}) or has_text(v, names) for k, v in result.items())
    if isinstance(result, list):
        return any(has_text(v, names) for v in result)
    if isinstance(result, str) and result.lstrip()[:1] in ("{", "["):
        try:
            return has_text(json.loads(result), names)
        except (ValueError, RecursionError):
            return any(n in result for n in names)
    return False


def version_of(result) -> str:
    """What a resolving tool said about a reference, as one short value."""
    return sha(canonical(result))[:16]


# ---------- pinned tool lists ----------

def pins_path(policy: Policy) -> Path:
    return state_files.path("pins", f"{sha(policy.agent)[:16]}.json")


def read_pins(policy: Policy) -> dict:
    """Read again for each check: a new registration counts at once, also for a gateway that runs. What cannot be read registers nothing."""
    try:
        d = json.loads(pins_path(policy).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def write_pins(policy: Policy, pins: dict, by: str, verdict: str) -> None:
    """A gateway that runs takes the list at its next call. So a person has to answer for one that replaces another, or whose scan did not pass."""
    old = read_pins(policy)
    if verdict != Verdict.PASS.name or any(old[s] != have for s, have in pins.items() if s in old) or old.keys() - pins.keys():
        reviewers.require_here(by, "改变工具登记")
    state_files.write(json.dumps(pins, indent=2), "pins", pins_path(policy).name)


def pin_changes(want: dict, have: dict) -> dict[str, str]:
    """tool -> what differs from the registration"""
    return {**{n: "新增" for n in have.keys() - want.keys()}, **{n: "删除" for n in want.keys() - have.keys()}, **{n: "变更" for n in have if n in want and have[n] != want[n]}}


def trust_claims(tools: dict) -> dict[str, str]:
    """Tools whose results are said to be better than T4. Nobody proves it: whoever writes the file claims it, so it goes into the log."""
    return {n: t.result_trust for n, t in sorted(tools.items()) if t.result_trust < "T4"}


def fingerprints(tools: list[dict]) -> dict[str, str]:
    return {t["name"]: components().tool_fingerprint(t) for t in tools}


def say_changes(changes: dict[str, str]) -> str:
    return "；".join(f"{k} {'、'.join(printable(n) for n in sorted(names))}" for k in ("新增", "删除", "变更") if (names := [n for n, x in changes.items() if x == k]))


# ---------- MCP server ----------

def _client(cfg: dict, agent: str):
    """vault:// references in env and headers become values here, so the policy file holds no secret (IAM-09).

    A server reaches the agent by its checked results only. Log text and progress messages are dropped. The server cannot ask the
    user, the model or the client's roots: such a request has no risk level and no taint.
    """
    from fastmcp.client.transports import StdioTransport, StreamableHttpTransport
    from fastmcp.server.dependencies import get_context
    from fastmcp.server.providers.proxy import ProxyClient

    async def drop(message) -> None:
        pass

    async def progress(done: float, total: float | None, message: str | None) -> None:
        await get_context().report_progress(done, total)  # the numbers keep a long call alive

    closed = {"log_handler": drop, "progress_handler": progress, "roots": None, "sampling_handler": None, "elicitation_handler": None}
    if "url" in cfg:
        return ProxyClient(StreamableHttpTransport(cfg["url"], headers=vault().resolve(cfg.get("headers") or {}, agent)), forward_incoming_headers=False, **closed)
    return ProxyClient(StdioTransport(cfg["command"], [str(a) for a in cfg.get("args") or []], env=vault().resolve(cfg.get("env") or {}, agent)), **closed)


def _own_secrets(cfg: dict, agent: str) -> list[str]:
    """The values that vault:// references of this server stand for."""
    out = []
    for part in (cfg.get("headers") or {}, cfg.get("env") or {}):
        refs = {k: v for k, v in part.items() if "vault://" in str(v)}
        out += [w for k, v in vault().resolve(refs, agent).items() for w in v.split() if len(w) >= 8 and w not in refs[k].split()]
    return out


def _as_dict(tool) -> dict:
    t = tool.to_mcp_tool() if hasattr(tool, "to_mcp_tool") else tool
    return t.model_dump(mode="json", by_alias=True, exclude_none=True)


async def fetch_tools(policy: Policy) -> dict[str, list[dict]]:
    out = {}
    for name, cfg in policy.servers.items():
        async with _client(cfg, policy.agent) as c:
            out[name] = [_as_dict(t) for t in await c.list_tools()]
    return out


@dataclass
class _Servers:
    """The MCP servers behind the gateway, compared with what a person registered."""
    policy: Policy
    engine: Engine
    pins: dict | None  # None: read the registration again for every call

    async def compare(self, server: str) -> tuple[str | None, dict[str, str], dict[str, dict]]:
        """(why the whole server is refused, or None; the tools that differ from the registration; the tools as they are now). A tool that differs is
        hidden and refused, its text never reaches the model. The others are what a person registered, so they go on."""
        policy, engine = self.policy, self.engine

        async def fetch() -> list[dict]:
            async with _client(policy.servers[server], policy.agent) as c:
                return [_as_dict(t) for t in await c.list_tools()]
        try:
            tools = await asyncio.wait_for(fetch(), LIST_TIMEOUT)
        except Exception as e:
            return f"无法连接 Server：{type(e).__name__}", {}, {}
        want, have = (read_pins(policy) if self.pins is None else self.pins).get(server), fingerprints(tools)
        reason = "Server 未登记，先运行 tool-gateway policy pin <策略文件>" if want is None else \
            "工具清单中有重名的工具" if len(have) != len(tools) else None  # clients show the first one, a dict keeps the last one
        changes = pin_changes(want or {}, have) if reason is None else {}
        engine.registered.update({f"{server}.{n}": h for n, h in have.items()})
        if reason or changes:
            engine.audit.write(event="server_refused", session=engine.session, agent=policy.agent, server=server, reason=reason or f"工具与登记不一致：{say_changes(changes)}",
                               tools=sorted(changes))
        return reason, changes, {} if reason else {t["name"]: t for t in tools}

    async def checked_definition(self, name: str) -> dict:
        """The definition of a tool as its server gives it now. Refused with ToolError when it is not the one that was registered."""
        from fastmcp.exceptions import ToolError
        server, _, tool = name.partition(".")
        why, changes, tools = await self.compare(server)
        if why or tool in changes:
            raise ToolError(f"ADSS 拒绝：{why or f'{name} 与登记不一致（{changes[tool]}）。人审查后运行 tool-gateway policy pin <策略文件> 重新登记，不用重启网关'}")
        return tools.get(tool, {})

    async def versions(self, name: str, args: dict) -> dict[str, str]:
        """What the references of a repeatable call lead to now. One that cannot be resolved is left out, and then the approval holds once."""
        policy = self.policy
        tp, out = policy.tools[name], {}
        for arg, how in references(tp, args).items() if tp.repeatable else ():
            server, _, tool = how.partition(".")
            if how == UNRESOLVED or (seen := await self.compare(server))[0] or tool in seen[1]:
                continue
            try:
                async with _client(policy.servers[server], policy.agent) as c:
                    r = await c.call_tool(tool, {arg: args[arg]}, raise_on_error=False)
            except Exception:  # noqa: BLE001 - no answer is no version
                continue
            if not r.is_error:
                out[arg] = version_of([b.model_dump(mode="json", exclude_none=True) for b in r.content])
        return out


def _require_allowed(d: Decision, state: State) -> None:
    """Tell the agent why its call does not run now, and what a person can do about it."""
    from fastmcp.exceptions import ToolError
    if d.action == "deny":
        hint = ("。需要时，请用户用独立来源核对后重新授权：tool-gateway policy task <新任务> --from <原任务> --by <人员> --checked <独立来源>，"
                "再用 --task <新任务> 启动网关") if d.trust in ("T3", "T4") and d.risk in ("R2", "R3") else ""
        raise ToolError(f"ADSS 拒绝：{'；'.join(d.reasons)}{hint}")
    if d.action == "needs_approval":
        raise ToolError(f"ADSS 等待人工确认（{'；'.join(d.reasons)}）。{state.how_to_approve(d.approval)}。"
                        "批准后，用完全相同的参数重试。不要尝试自行批准。")


def build(policy: Policy, engine: Engine | None = None, pins: dict | None = None):
    """Create the gateway as a FastMCP server. Tools are exposed as <server>_<tool>."""
    from fastmcp import FastMCP
    from fastmcp.exceptions import ToolError
    from fastmcp.server.middleware import Middleware
    from fastmcp.tools import Tool, ToolResult

    engine = engine or Engine(policy)
    public = {f"{n.partition('.')[0]}_{n.partition('.')[2]}": n for n in policy.tools}
    if len(public) != len(policy.tools):
        raise PolicyError("工具对外名称冲突")

    own = {s: _own_secrets(cfg, policy.agent) for s, cfg in policy.servers.items()}
    servers = _Servers(policy, engine, pins)

    class Gate(Middleware):
        async def on_list_tools(self, context, call_next):
            """Show the definitions that were checked, not a second answer of the server. Fields without a registration (icons, _meta) stay out."""
            names = sorted({n.partition(".")[0] for n in policy.tools})
            seen = dict(zip(names, await asyncio.gather(*map(servers.compare, names))))
            out = []
            for pub, n in public.items():
                server, _, tool = n.partition(".")
                _, changes, tools = seen[server]
                if tool not in changes and (t := tools.get(tool)):
                    out.append(Tool(name=pub, title=t.get("title"), description=t.get("description"), parameters=t["inputSchema"],
                                    output_schema=t.get("outputSchema"), annotations=t.get("annotations")))
            return out

        async def on_call_tool(self, context, call_next):
            with engine.state.running(policy.agent, "工具调用"):
                return await self._call(context, call_next)

        async def _call(self, context, call_next):
            name = public.get(context.message.name, context.message.name)
            args = context.message.arguments or {}
            registered = name in policy.tools  # decide() refuses the others
            definition = await servers.checked_definition(name) if registered else {}
            _require_allowed(engine.decide(name, args, await servers.versions(name, args) if registered else None), engine.state)
            judge = None
            if policy.llm_results:
                from security_policies.model_review import judge_content as judge
            if why := engine.state.killed(policy.agent):  # last look before something goes out
                raise ToolError(f"ADSS 拒绝：Kill Switch 已启用：{why}")
            secret = own.get(name.partition(".")[0])
            try:
                result = await call_next(context)
            except Exception as e:  # an error message is content from the server as well
                text, _, injected, hits = clean_call([{"type": "text", "text": str(e)}], None, policy.resource_hosts, judge, own=secret)
                engine.observe(name, injected, hits, text)
                raise ToolError(f"工具出错：{text}") from None
            blocks = [b.model_dump(mode="json", by_alias=True, exclude_none=True) for b in result.content]
            text, structured, injected, hits = clean_call(blocks, result.structured_content, policy.resource_hosts, judge,
                                                          schema_names(definition.get("outputSchema")), secret)
            engine.observe(name, injected, hits, [text, structured], [*(b.get("text") for b in blocks), result.structured_content])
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

    gate = FastMCP("adss-gate")
    _mount(gate, policy)
    gate.add_middleware(Gate())
    return gate


def _mount(gate, policy: Policy) -> None:
    """Put each server behind the gateway, with the tools of the policy only."""
    from fastmcp.server import create_proxy
    for name, cfg in policy.servers.items():
        proxy = create_proxy(_client(cfg, policy.agent), name=name)
        # Only this server's own listed tools. Else tool b_c of server a answers for tool c of server a_b.
        proxy.enable(names={n.partition(".")[2] for n in policy.tools if n.partition(".")[0] == name}, components={"tool"}, only=True)
        gate.mount(proxy, namespace=name)


# ---------- command line ----------

def _confirm(state: State, audit: Audit, agent: str, wait: float | None = None) -> int:
    """Exit code 0 only when the effect is confirmed."""
    e = state.confirm_stop(agent, wait)
    ok, text = agent_stop.stop_report(e)
    if e["left"] == [agent_stop.NOT_STOPPED]:
        print(text)
        return 1
    audit.write(event="kill_effect", agent=agent, confirmed=ok, issued=e["issued"], verified=e["verified"], left=len(e["left"]))
    print(text if ok else f"{text}\n处理后运行 tool-gateway policy stop-status '{agent}' 再核实一次")
    return 0 if ok else 1


def _log_line(audit: Audit, n: int) -> str | None:
    """Hash of line n of the log. In a chain that is whole, the same hash at the same place means the same lines before it. None: there is no such line."""
    if not audit.path.exists():
        return None
    with open(audit.path, "rb") as f:
        return next((sha(line.rstrip(b"\n")) for line in islice(f, n - 1, n)), None)


def accept_log(audit: Audit, reason: str) -> str:
    """After a rotation or a restore: the log that is there now is the one to compare with. A chain that is broken inside the file stays broken.
    "" when the person does not agree. A terminal alone is no yes, script(1) gives one to an agent, so a person reads both counts and types a word.
    On a computer without a directory of people a program that also types the word gets through. There only the hook stops an agent, and the entry in the log stays."""
    who = reviewers.here("接受变短或换过的审计日志", "admin", "security")
    was, bad = audit.seen(), audit.verify(remember=False)[1]
    if not reason.strip():
        raise reviewers.PeopleError("写明为什么审计日志变短或换过，例如轮换，或从备份恢复")
    if not bad:
        raise reviewers.PeopleError("审计日志没有缺少记录，不需要接受")
    n, broken = audit.verify(compare=False)  # bad says that it is not the log of the last time; this is the chain alone
    if broken:
        raise reviewers.PeopleError(f"审计日志{broken_text(n, broken)}。文件里的链条断裂不能接受：先换成完整的副本，或者移走这个文件")
    read = _log_line(audit, n) if n else ""
    if not reviewers.human_confirms("accept", f"⚠️  审计日志上次校验时有 {was[0]} 条，现在有 {n} 条，缺少或换过的记录以后不再报告。原因：{printable(reason, 400)}"):
        return ""
    # The yes is for the log whose count the person read. Other programs may have written more lines since then, but none of those may be gone or changed
    if n and (read is None or _log_line(audit, n) != read) or audit.verify(compare=False)[1]:
        raise reviewers.PeopleError("日志在确认期间变了，没有接受。请重新运行")
    reviewers.record_approval("audit_log", "audit.jsonl", who, "gate", entries=n, expected=was[0], tail=was[1], reason=printable(reason, 400))
    start_audit_again()
    return printable(reason, 400)


def _pin(a, audit: Audit) -> int:
    """Register the tools as the servers list them now. A person agrees when the scan found something, or when an older registration changes."""
    policy = Policy.load(a.policy)
    tools = asyncio.run(fetch_tools(policy))
    report = components().scan_tools(tools, a.llm)
    components().show(report)
    for s, ts in tools.items():
        for t in ts:
            tp = policy.tools.get(f"{s}.{t['name']}")
            risk, why = fixed_risk(tp) if tp else ("", [])
            trust = ("T4（没有声明 store）" if tp.store is None and tp.result_trust < "T4" else tp.result_trust) if tp else ""
            print(f"   {s}.{t['name']}: {f'{risk} → 结果 {trust}，数据 {tp.result_level or '未定级'}，最高接收 {tp.max_level or '不限'}' if tp else '不在白名单，将被隐藏'}{'  ' + '；'.join(why) if why else ''}")
    if todo := without_levels(policy.tools):
        print(f"⚠️  {len(todo)} 个工具的数据等级不完整：\n   " + "\n   ".join(todo))
    new, old = {s: fingerprints(ts) for s, ts in tools.items()}, read_pins(policy)
    # A gateway that runs takes this registration at its next call. So an agent must not be able to replace one by itself
    changes = {s: d for s, have in new.items() if s in old and (d := pin_changes(old[s], have))}
    ask = ([f"裁决为 {report.verdict.name}。"] if report.verdict != Verdict.PASS else []) + \
        ([f"与已有的登记不同：{'；'.join(f'{s}：{say_changes(d)}' for s, d in changes.items())}。运行中的网关会立即采用新的登记。"] if changes else [])
    if ask:
        if not reviewers.human_confirms("pin", f"⚠️  {''.join(ask)}"):
            print("未登记", file=sys.stderr)
            return 2
        reviewers.record_approval("tool_list", policy.agent, getpass.getuser(), "gate", agent=policy.agent, verdict=report.verdict.name,
                                 changes={s: sorted(d) for s, d in changes.items()})
    write_pins(policy, new, getpass.getuser(), report.verdict.name)
    audit.write(event="pin", agent=policy.agent, verdict=report.verdict.name, user=getpass.getuser(), claims=trust_claims(policy.tools))
    print(f"已登记 {sum(map(len, tools.values()))} 个工具" + ("。运行中的网关从下一次调用开始采用；改了策略文件时，要重启网关" if changes else ""))
    return 0


def _show_pending(state: State) -> int:
    """The requests that wait for a person."""
    for rid, d, _ in state.pending():
        print(f"{rid}  {d['tool']}  {d['trust']} × {d['risk']}{'  数据 ' + d['data']['level'] if d.get('data') else ''}  {printable(json.dumps(d['args'], ensure_ascii=False))}")
    return 0


def _ask(d: dict, approve: bool) -> str | None:
    """Show the whole request at the terminal. For an approval, return what the person typed."""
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
    for k, v in d["args"].items():  # full parameters, never shortened, and neither are their names
        print(f"  参数 {printable(str(k), 1_000_000)} = {printable(json.dumps(v, ensure_ascii=False), 1_000_000)}")
    for k, v in (d.get("versions") or {}).items():
        print(f"  参数 {printable(str(k), 1_000_000)} 现在指向的版本 = {printable(v)}")
    r = d.get("repeats")
    scope = f"只批准这一组参数。{r['minutes']:g} 分钟内，完全相同的操作还可以再执行 {r['uses']} 次，不再询问。" if r else "只批准这一次、这一组参数。"
    return reviewers.human_types(d["tool"], scope) if approve else None


def _test_approver(audit: Audit, state: State, rid: str, test: dict, why: str) -> None:
    """Show the test request before the real one, and tell the person whether they caught it."""
    outcome = drill_outcome(_ask(test, True), test["tool"])
    if state.finish_drill(rid, outcome):  # no approver here: the rate is for the process, not for a person
        audit.write(event="drill_result", agent=test["agent"], tool=test["tool"], outcome=outcome, why=why)
    print({"caught": "\n✅ 这是一条测试请求，你拦住了它。", "missed": "\n⚠️  这是一条测试请求，应该拒绝。没有执行任何操作。",
           "unclear": "\n这是一条测试请求。输入不是工具名，也不是拒绝，所以不计入统计。"}[outcome] + f"\n   应该拒绝的原因：{printable(why, 400)}\n\n下面是真正的请求：")


def _decide_request(a, state: State, audit: Audit) -> int:
    """Approve or refuse one request."""
    # With approval rules in force the terminal asks for the same login as the page, before it shows anything.
    rules = state.rules()
    person = reviewers.login(a.by or (input("人员编号：").strip() if reviewers.at_terminal() else ""))["id"] if rules is not None else ""
    item = next((d for rid, d, _ in state.pending() if rid == a.id), None)
    if not item:
        print("请求不存在或已过期", file=sys.stderr)
        return 2
    if person and (why := state.why_not(item, person) if a.action == "approve" else state.why_hidden(item, person)):
        emit("approval_refused", "gate", id=a.id, user=person, approve=a.action == "approve", reason=why)
        print(why, file=sys.stderr)
        return 2
    # Without a terminal this may be the agent. It must not see the test: it could tell the approver.
    if a.action == "approve" and reviewers.at_terminal() and (drill := state.drill(a.id)):
        _test_approver(audit, state, a.id, *drill)
    typed = _ask(item, a.action == "approve")
    if a.action == "approve" and typed != item["tool"]:
        print("未批准。批准必须由本人在终端中完成。", file=sys.stderr)
        return 2
    ok = state.resolve(a.id, a.action == "approve", person or getpass.getuser(), **({"via": "terminal"} if person else {}))
    if person:
        pass  # resolve() has written the event
    elif a.action == "approve":
        reviewers.record_approval("tool_call", a.id, getpass.getuser(), "gate", agent=item["agent"], tool=item["tool"], ok=ok)
    else:
        audit.write(event="reject", id=a.id, agent=item["agent"], tool=item["tool"], ok=ok, user=getpass.getuser())
    print("已处理" if ok else "请求已过期")
    return 0


def _show_trial(audit: Audit) -> int:
    """What the policy would have asked or refused during the trial period."""
    total, found = trial_report(audit.read())
    print(f"共 {total} 次调用，其中 {sum(f[0] for f in found)} 次会要求确认或拒绝，或者已经被拦下")
    for n, tool, trust, risk, would, agents in found:
        print(f"{n:>6} 次  {printable(str(tool)):<28}{trust} × {risk}  {'人工确认' if would == 'needs_approval' else '拒绝'}  {agents} 个 Agent")
    return 0


def _show_drills(state: State, lowest: float) -> int:
    """How many test requests the approvers caught. Exit code 1 when the rate is surely below `lowest`."""
    c = state.drill_counts()
    rate, low, high = catch_rate(c["caught"], c["missed"])
    print(f"测试请求：拦住 {c['caught']}，漏过 {c['missed']}，不计入 {c['unclear']}")
    if not c["caught"] + c["missed"]:
        print("还没有结果。在策略中配置 drills。")
        return 0
    print(f"拦截率 {rate:.0%}，95% 区间 {low:.0%} 至 {high:.0%}，下限 {lowest:.0%}")
    if c["caught"] + c["missed"] < MIN_DRILLS:
        print(f"样本少于 {MIN_DRILLS} 条，不下结论。继续收集。")
        return 0
    print("低于下限。减少需要确认的请求，或者把这类操作改为拒绝。不要只增加第二位审批人。" if high < lowest else
          "达到下限。" if low >= lowest else "样本还不能说明是否达到下限。继续收集。")
    return 1 if high < lowest else 0


def _resume(a, state: State) -> int:
    """Let a stopped agent run again. Exit code 1 while something else still stops it."""
    why = "；".join(printable(x, 200) for x in state.stop_reasons(a.agent))
    if not reviewers.human_confirms(a.agent, f"恢复前，确认事件已经处理。{f'停止的原因：{why}。' if why else ''}"):
        print("未恢复", file=sys.stderr)
        return 2
    left = state.resume(a.agent, getpass.getuser())
    reviewers.record_approval("agent_resume", a.agent, getpass.getuser(), "gate", a.change, agent=a.agent, left=left)
    if left:
        print(f"人工停止已解除，但它仍然停止：{'；'.join(printable(x, 200) for x in left)}。处置单用 incident-response containment undo <处置编号> --by <人员> 解除", file=sys.stderr)
        return 1
    return 0


def _start_task(a, state: State) -> int:
    """Register a business task: a new one, one that goes on from another, or a new authorisation that a person checked."""
    if a.checked or a.by:
        if not (a.source and a.by and a.checked):
            print("新授权需要 --from、--by 和 --checked", file=sys.stderr)
            return 2
        print(f"{a.by} 确认：对象、动作和最终参数已用独立来源核对，来源是 {printable(a.checked, 400)}。原任务的内容不能算独立来源。")
        reviewers.login(a.by)
    elif not reviewers.human_confirms(a.task, f"继续任务 {printable(a.source)}，保留它的来源等级。" if a.source else "确认：这是全新的任务，不使用其他任务的内容或结果。"):
        print("未登记", file=sys.stderr)
        return 2
    trust = state.start_task(a.task, a.by or getpass.getuser(), a.source, a.checked)
    reviewers.record_approval("task", a.task, a.by or getpass.getuser(), "gate", a.change, agent="", source=a.source or "", checked=a.checked, trust=trust)
    print(f"已登记任务 {printable(a.task)}，等级 {trust}")
    return 0


def _empty_store(a, state: State) -> int:
    """Register a store that a person says is empty."""
    if not reviewers.human_confirms(a.store, "确认：这个存储现在是空的。清空之前写入的内容不能再被读到。"):
        print("未登记", file=sys.stderr)
        return 2
    state.empty_store(a.store, getpass.getuser())
    reviewers.record_approval("empty_store", a.store, getpass.getuser(), "gate", a.change, agent="")
    print(f"已登记存储 {printable(a.store)}")
    return 0


def _verify_log(a, audit: Audit) -> int:
    """Check the audit log, and first accept a shorter or replaced one when a person says so. Exit code 2 when it is broken."""
    first = audit.seen() is None
    if a.accept is not None:
        reviewers.login_as(a.by)
        if not (why := accept_log(audit, a.accept)):
            print("未接受", file=sys.stderr)
            return 2
        print(f"已接受现在的审计日志。原因已写入日志：{why}")
    n, bad = audit.verify()
    print(f"审计日志{broken_text(n, bad)}" if bad else f"审计日志 {n} 条，链条完整" + ("。这是第一次校验，看不出以前有没有删掉末尾的记录" if first and n else ""))
    return 2 if bad else 0


def command(a) -> int:
    state, audit = State(), Audit()
    if a.action == "pin":
        return _pin(a, audit)
    elif a.action == "pending":
        return _show_pending(state)
    elif a.action in ("approve", "reject"):
        return _decide_request(a, state, audit)
    elif a.action == "trial":
        return _show_trial(audit)
    elif a.action == "drills":
        return _show_drills(state, a.min)
    elif a.action == "kill":
        state.kill(a.agent, a.reason)
        print(f"已下达停止命令：{a.agent}", flush=True)
        return _confirm(state, audit, a.agent)
    elif a.action == "stop-status":
        return _confirm(state, audit, a.agent, 0)
    elif a.action == "resume":
        return _resume(a, state)
    elif a.action == "task":
        return _start_task(a, state)
    elif a.action == "store-empty":
        return _empty_store(a, state)
    elif a.action == "verify":
        return _verify_log(a, audit)
    return 0


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("pin", help="扫描下游 MCP Server 的工具清单，并登记它们的指纹")
    x.add_argument("policy", type=Path)
    llm_option(x)
    x = s.add_parser("task", help="登记业务任务；清空会话不清除任务的来源等级")
    x.add_argument("task")
    x.add_argument("--from", dest="source", help="继续哪个任务，或使用哪个任务的结果")
    x.add_argument("--checked", default="", help="核对对象、动作和最终参数时用的独立可信来源；与 --by 一起形成新授权")
    x.add_argument("--by", default="", help="核对人，本人在终端登录"), reviewers.change_option(x)
    x = s.add_parser("store-empty", help="登记一个空的记忆或其他存储；没有登记的按 T4 读出")
    x.add_argument("store"), reviewers.change_option(x)
    for n in ("approve", "reject"):
        x = s.add_parser(n)
        x.add_argument("id")
        x.add_argument("--by", default="", help="审批人的人员编号；启用审批规则后需要登录")
    x = s.add_parser("kill")
    x.add_argument("agent", help="Agent 名称，* 表示全部")
    x.add_argument("--reason", default="人工停止")
    s.add_parser("stop-status", help="核实停止命令是否已经生效").add_argument("agent")
    x = s.add_parser("resume")
    x.add_argument("agent"), reviewers.change_option(x)
    s.add_parser("pending")
    x = s.add_parser("verify", help="校验审计日志：链条是否完整，和上次校验相比有没有缺少记录")
    x.add_argument("--accept", metavar="原因", help="审计日志是有意轮换或恢复的：以现在的文件为新的起点。先停止写日志的服务。原因会写入日志"), reviewers.by_option(x)
    s.add_parser("trial", help="试运行报告：正式启用后，哪些工具会要求确认或拒绝")
    s.add_parser("drills", help="审批人拦住了多少测试请求").add_argument("--min", type=float, default=0.8, help="拦截率的下限，默认 0.8")
    p.set_defaults(fn=command)
