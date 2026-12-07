"""K07 MCP policy gateway: T x R matrix, taint tracking, approvals, test requests for approvers, budgets, pinned tools, kill switch, audit log."""
from __future__ import annotations

import json
import math
import random
import re
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

from . import guard, secretstore
from .models import home
from .scan import tool_fingerprint
from .store import Audit, canonical, sha

ACTIONS = ["allow", "allow_log", "approve", "deny"]  # ordered by strictness
MATRIX = {  # handbook chapter 07, section 4.0.2
    "T0": {"R0": "allow", "R1": "allow", "R2": "allow_log", "R3": "approve"},
    "T1": {"R0": "allow", "R1": "allow_log", "R2": "allow_log", "R3": "approve"},
    "T2": {"R0": "allow", "R1": "allow_log", "R2": "approve", "R3": "approve"},
    "T3": {"R0": "allow_log", "R1": "allow_log", "R2": "approve", "R3": "deny"},
    "T4": {"R0": "allow_log", "R1": "approve", "R2": "deny", "R3": "deny"},
}
APPROVAL_TTL = 30 * 60
MIN_DRILLS = 10  # fewer answers give no verdict on the approvers


class PolicyError(RuntimeError):
    pass


# ---------- policy ----------

@dataclass
class ToolPolicy:
    risk: str
    result_trust: str = "T4"
    escalate: list[dict] = field(default_factory=list)
    daily_sum: dict | None = None


@dataclass
class Policy:
    agent: str
    servers: dict[str, dict]
    tools: dict[str, ToolPolicy]
    initial_trust: str = "T1"
    matrix: dict = field(default_factory=lambda: MATRIX)
    calls_per_session: int = 300
    allow_hosts: list[str] = field(default_factory=list)
    llm_results: bool = False
    drill_rate: float = 0.0
    drills: list[dict] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> "Policy":
        raw = yaml.safe_load(Path(path).read_text("utf-8"))
        unknown = set(raw) - {"agent", "servers", "tools", "initial_trust", "matrix", "limits", "egress_allowlist", "llm_results", "drills"}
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
                if ACTIONS.index(act) < ACTIONS.index(MATRIX[t][r]):
                    raise PolicyError(f"矩阵 {t} × {r} 只能改得更严格（默认 {MATRIX[t][r]}）")
                matrix[t][r] = act
        rate, drills = _load_drills(raw.get("drills"), tools, matrix)
        return cls(raw["agent"], raw["servers"], tools, trust, matrix,
                   int((raw.get("limits") or {}).get("calls_per_session", 300)), raw.get("egress_allowlist") or [],
                   bool(raw.get("llm_results")), rate, drills)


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
        if not any(row[risk] == "approve" for row in matrix.values()):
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
    if risk == "R2" and guard.check(canonical(args), "output", min_level="L4").data_level == "L4":
        risk = "R3"
        why.append("参数含 L4 数据，升级到 R3")
    return risk, why


# ---------- state ----------

class State:
    """Approvals, daily budgets and the kill switch. Shared by the gateway and the CLI."""

    def __init__(self, path: Path | None = None):
        self.path = path or home() / "gate.db"
        with closing(self._db()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, session TEXT, digest TEXT, detail TEXT, "
                       "created REAL, status TEXT, UNIQUE(session, digest, created))")
            db.execute("CREATE TABLE IF NOT EXISTS spend(day TEXT, agent TEXT, tool TEXT, total REAL, PRIMARY KEY(day, agent, tool))")
            db.execute("CREATE TABLE IF NOT EXISTS killed(agent TEXT PRIMARY KEY, reason TEXT)")
            # A test request lives here and never in `approvals`, the only table that consume() reads. So it can never run.
            db.execute("CREATE TABLE IF NOT EXISTS drills(id TEXT PRIMARY KEY, detail TEXT, why TEXT, outcome TEXT)")

    def _db(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    def request(self, session: str, digest: str, detail: dict, drill: tuple[dict, str] | None = None) -> str:
        """`drill` is (detail, why). The approver sees it first when they open this request."""
        with closing(self._db()) as db, db:
            row = db.execute("SELECT id FROM approvals WHERE session=? AND digest=? AND status='pending' AND created>?",
                             (session, digest, time.time() - APPROVAL_TTL)).fetchone()
            if row:
                return row[0]
            rid = secrets.token_hex(4)
            db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,'pending')", (rid, session, digest, canonical(detail), time.time()))
            if drill:
                db.execute("INSERT INTO drills VALUES(?,?,?,NULL)", (rid, canonical(drill[0]), drill[1]))
            return rid

    def drill(self, rid: str) -> tuple[dict, str] | None:
        with closing(self._db()) as db:
            row = db.execute("SELECT detail, why FROM drills WHERE id=? AND outcome IS NULL", (rid,)).fetchone()
            return (json.loads(row[0]), row[1]) if row else None

    def finish_drill(self, rid: str, outcome: str) -> bool:
        with closing(self._db()) as db, db:
            return db.execute("UPDATE drills SET outcome=? WHERE id=? AND outcome IS NULL", (outcome, rid)).rowcount == 1

    def drill_counts(self) -> dict[str, int]:
        with closing(self._db()) as db:
            return {"caught": 0, "missed": 0, "unclear": 0, **dict(db.execute(
                "SELECT outcome, COUNT(*) FROM drills WHERE outcome IS NOT NULL GROUP BY outcome"))}

    def pending(self) -> list[tuple[str, dict, float]]:
        with closing(self._db()) as db:
            return [(i, json.loads(d), c) for i, d, c in db.execute(
                "SELECT id, detail, created FROM approvals WHERE status='pending' AND created>? ORDER BY created",
                (time.time() - APPROVAL_TTL,))]

    def resolve(self, rid: str, approved: bool) -> bool:
        with closing(self._db()) as db, db:
            return db.execute("UPDATE approvals SET status=?, created=? WHERE id=? AND status='pending' AND created>?",
                              ("approved" if approved else "denied", time.time(), rid, time.time() - APPROVAL_TTL)).rowcount == 1

    def consume(self, session: str, digest: str) -> str | None:
        """Use an approval once, for exactly these arguments in this session."""
        with closing(self._db()) as db, db:
            row = db.execute("UPDATE approvals SET status='used' WHERE id=(SELECT id FROM approvals WHERE session=? AND digest=? "
                             "AND status='approved' AND created>? LIMIT 1) RETURNING id",
                             (session, digest, time.time() - APPROVAL_TTL)).fetchone()
            return row[0] if row else None

    def reserve(self, agent: str, tool: str, amount: float, limit: float) -> bool:
        """Book the amount before the call, so parallel calls cannot exceed the limit together."""
        with closing(self._db()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            key = (date.today().isoformat(), agent, tool)
            used = (db.execute("SELECT total FROM spend WHERE day=? AND agent=? AND tool=?", key).fetchone() or [0])[0]
            if used + amount > limit:
                return False
            db.execute("INSERT OR REPLACE INTO spend VALUES(?,?,?,?)", (*key, used + amount))
            return True

    def kill(self, agent: str, reason: str) -> None:
        with closing(self._db()) as db, db:
            db.execute("INSERT OR REPLACE INTO killed VALUES(?,?)", (agent, reason))

    def resume(self, agent: str) -> None:
        with closing(self._db()) as db, db:
            db.execute("DELETE FROM killed WHERE agent=?", (agent,))

    def killed(self, agent: str) -> str | None:
        with closing(self._db()) as db:
            row = db.execute("SELECT reason FROM killed WHERE agent IN (?, '*')", (agent,)).fetchone()
            return row[0] if row else None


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
    action: str  # allow | allow_log | approve | deny
    trust: str
    risk: str
    reasons: list[str]
    approval: str | None = None


class Engine:
    """Decides on calls for one session. Knows nothing about MCP, so every rule is testable."""

    def __init__(self, policy: Policy, state: State | None = None, audit: Audit | None = None):
        self.policy, self.state, self.audit = policy, state or State(), audit or Audit()
        self.session = secrets.token_hex(8)
        self.trust = policy.initial_trust
        self.calls = 0

    def decide(self, tool: str, args: dict) -> Decision:
        d = self._decide(tool, args)
        self.audit.write(event="decision", session=self.session, agent=self.policy.agent, tool=tool,
                         args=guard.redact_object(args), args_sha256=sha(canonical(args)),
                         trust=d.trust, risk=d.risk, action=d.action, reasons=d.reasons, approval=d.approval)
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
        risk, why = effective_risk(tp, args)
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
        if action == "approve":
            digest = sha(canonical([tool, args]))
            used = self.state.consume(self.session, digest)
            if not used:
                rid = self.state.request(self.session, digest, {
                    "agent": p.agent, "tool": tool, "args": args, "trust": t, "risk": risk, "reasons": why}, self._drill(tool))
                return Decision("approve", t, risk, why, rid)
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
                risk, why = effective_risk(p.tools[tool], d["args"])
                if p.matrix[self.trust][risk] == "approve":
                    found.append(({"agent": p.agent, "tool": tool, "args": d["args"], "trust": self.trust, "risk": risk,
                                   "reasons": [*why, f"{self.trust} × {risk}"]}, d["why"]))
        return random.choice(found) if found else None

    def observe(self, tool: str, injected: bool, hits: list[dict]) -> None:
        """Lower the session trust after a tool returns. It never rises again in this session."""
        before = self.trust
        tp = self.policy.tools.get(tool)
        self.trust = max(self.trust, "T4" if injected or not tp else tp.result_trust)
        self.audit.write(event="result", session=self.session, agent=self.policy.agent, tool=tool, trust_before=before,
                         trust_after=self.trust, injection=injected, hits=[{k: h[k] for k in ("type", "name") if k in h} for h in hits])


def clean_result(value, allow_hosts: list[str], judge=None) -> tuple[object, bool, list[dict]]:
    """Apply the guardrail to every string in a result, keys included.

    The injection check also runs once on the joined text: an attack split over several fields must not pass.
    """
    hits: list[dict] = []
    strings: list[str] = []

    def one(s: str) -> str:
        strings.append(s)
        r = guard.check(s, "input", min_level="L4")
        hits.extend(r.hits)
        text, extra = guard.strip_external_resources(r.text, allow_hosts)
        hits.extend(extra)
        return text

    def walk(x):
        if isinstance(x, str):
            return one(x)
        if isinstance(x, list):
            return [walk(v) for v in x]
        if isinstance(x, dict):
            return {one(str(k)): walk(v) for k, v in x.items()}
        return x

    cleaned = walk(value)
    whole = guard.check("\n".join(strings), "input", judge=judge, min_level="L4") if strings else None
    injected = any(h["type"] == "injection" for h in hits) or bool(whole and whole.injection)
    if whole and whole.action == "block" and "[内容已拦截" not in canonical(cleaned):
        hits += whole.hits
        cleaned = _blank(cleaned, whole.text)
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
        return "Server 未登记，先运行 adss gate pin"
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
            name = public.get(context.message.name, context.message.name)
            args = context.message.arguments or {}
            server = name.partition(".")[0]
            if name in policy.tools and (why := await refused(server)):
                raise ToolError(f"ADSS 拒绝：{why}")
            d = engine.decide(name, args)
            if d.action == "deny":
                hint = "。需要时，请用户在新会话中重新发起" if d.trust in ("T3", "T4") and d.risk in ("R2", "R3") else ""
                raise ToolError(f"ADSS 拒绝：{'；'.join(d.reasons)}{hint}")
            if d.action == "approve":
                raise ToolError(f"ADSS 等待人工确认（{'；'.join(d.reasons)}）。请用户本人在终端运行：adss gate approve {d.approval}。"
                                "批准后，用完全相同的参数重试。不要尝试自行批准。")
            judge = None
            if policy.llm_results:
                from .llm import judge_content as judge
            try:
                result = await call_next(context)
            except Exception as e:  # an error message is content from the server as well
                text, injected, hits = clean_result(str(e), policy.allow_hosts, judge)
                engine.observe(name, injected, hits)
                raise ToolError(f"工具出错：{text}") from None
            blocks, injected, hits = clean_result(
                [b.model_dump(mode="json", by_alias=True, exclude_none=True) for b in result.content], policy.allow_hosts, judge)
            structured, inj2, hits2 = clean_result(result.structured_content, policy.allow_hosts, judge)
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
