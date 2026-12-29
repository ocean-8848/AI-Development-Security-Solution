"""K07 decisions inside an agent platform that people already use. A thin plugin calls decide() before a tool and observe() after it."""
from __future__ import annotations

import hmac
import json
import logging
import re
import secrets
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from inspection_runtime.local_keys import derive
from inspection_runtime.state_store import Audit, canonical, db
from security_policies.tool_call_policy import LEVELS, Policy
from security_policies.trust_risk_matrix import MATRIX
from .call_gateway import Engine, State
from .result_cleaning import clean_call, schema_names

LOG = logging.getLogger("tool_gateway.platform_decisions")
SCHEMA = "CREATE TABLE IF NOT EXISTS gate_sessions(agent TEXT, session TEXT, state TEXT, PRIMARY KEY(agent, session))"
# Of an Engine, `policy`, `state` and `audit` do not belong to one session. `key` and `marks` do, but are never saved: with the key beside them, the hashes of short values such as phone numbers could be reversed. The level is what decides;
# these two only tell the approver about literal repeats.
NOT_SAVED = {"policy", "state", "audit", "key", "marks"}
MAX_ARGS = 200_000  # characters. The checks run inside one database transaction, and all sessions wait for it


@dataclass
class Answer:
    allow: bool
    text: str = ""  # for the model
    code: str = ""  # allow | deny | needs_approval | error
    result: object = None  # observe(): what the model may read


# ---------- session state: written by one worker, read by the next ----------

def _pack(v):
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, list):
        return [_pack(x) for x in v]
    if isinstance(v, (tuple, set, frozenset)):
        return {type(v).__name__: [_pack(x) for x in (v if isinstance(v, tuple) else sorted(v))]}
    if isinstance(v, dict) and all(isinstance(k, str) for k in v):
        return {"dict": {k: _pack(x) for k, x in v.items()}}
    raise TypeError(f"会话状态中有不能保存的类型：{type(v).__name__}")  # losing a field in silence would reset it


def _unpack(v):
    if isinstance(v, list):
        return [_unpack(x) for x in v]
    if isinstance(v, dict):
        (kind, inside), = v.items()
        if kind == "dict":
            return {k: _unpack(x) for k, x in inside.items()}
        return {"tuple": tuple, "set": set, "frozenset": frozenset}[kind](_unpack(x) for x in inside)
    return v


def _fields(e: Engine) -> dict:
    """Every field of the session. A field that the engine gets later has to come in here or in NOT_SAVED; a test compares them."""
    return {"session": e.session, "task": e.task, "trust": e.trust, "level": e.level, "raised_by": e.raised_by, "partial": e.partial, "calls": e.calls,
            "denied": e.denied, "registered": e.registered}


def _restore(e: Engine, saved: str) -> None:
    fresh, old = _fields(e), {k: _unpack(v) for k, v in json.loads(saved).items()}
    # A state of another version, or a damaged one, must not become a fresh and trusted session.
    if old.keys() != fresh.keys() or old["session"] != e.session or old["trust"] not in MATRIX or old["level"] not in LEVELS:
        raise ValueError("无法识别保存的会话状态")
    for k, v in old.items():
        if fresh[k] is not None and type(v) is not type(fresh[k]):
            raise ValueError("无法识别保存的会话状态")
    e.task, e.trust, e.level, e.raised_by, e.partial = old["task"], old["trust"], old["level"], old["raised_by"], old["partial"]
    e.calls, e.denied, e.registered = old["calls"], old["denied"], old["registered"]
    e.partial |= e.level >= "L3"  # the approver must not read "no repeats found" as "checked"


class _Tagged(Audit):
    """The normal audit log. Each entry also says which platform asked."""

    def __init__(self, **extra):
        super().__init__()
        self.extra = extra

    def write(self, **entry) -> dict:
        return super().write(**entry, **self.extra)


# ---------- decisions ----------

class PlatformGate:
    """One per plugin. Keeps no session in memory, so any worker of the platform can take the next call.

    Nothing here raises, not even the constructor: some platforms go on without a plugin that fails to load.
    """

    def __init__(self, policy: str | Path, platform: str):
        self.platform, self.policy, self.broken = platform, None, ""
        try:
            self.policy = Policy.load(Path(policy))
        except Exception as e:
            self.refuse_all(f"无法读取策略（{type(e).__name__}: {e}）")

    def refuse_all(self, reason: str) -> None:
        """A wrong configuration. Refuse every call until somebody corrects it."""
        LOG.error("ADSS 插件配置错误，将拒绝所有工具调用：%s", reason)
        self.broken = self.broken or reason

    def _run(self, session: str, work) -> Answer:
        try:
            if self.broken:
                raise RuntimeError(self.broken)
            if not isinstance(session, str) or not session.strip() or len(session) > 500:
                raise ValueError("没有可信的会话编号")
            state = State()  # before the transaction: it can create tables
            with db(SCHEMA) as c:  # from reading to writing. Two workers must not decide on the same old state
                e = Engine(self.policy, state, _Tagged(platform=self.platform))
                e.session = f"{self.platform}:{session}"
                row = c.execute("SELECT state FROM gate_sessions WHERE agent=? AND session=?", (self.policy.agent, e.session)).fetchone()
                if row:
                    _restore(e, row[0])
                answer = work(e)
                c.execute("INSERT OR REPLACE INTO gate_sessions VALUES(?,?,?)",
                          (self.policy.agent, e.session, canonical({k: _pack(v) for k, v in _fields(e).items()})))
            return answer
        except Exception as e:
            LOG.error("ADSS 无法判断，已拒绝：%s: %s", type(e).__name__, e)
            with suppress(Exception):  # the log may be the part that is broken
                Audit().write(event="gate_plugin_error", platform=self.platform, error=type(e).__name__)
            return Answer(False, "ADSS 拒绝：安全检查暂时不可用，操作没有放行。请联系管理员", "error")

    def decide(self, session: str, tool: str, args: dict | None, seen: bool = True) -> Answer:
        """seen=False: the platform will not show us the result. Then it counts as one with an injection."""
        def work(e: Engine) -> Answer:
            if not isinstance(tool, str) or not isinstance(args or {}, dict):
                raise TypeError("工具名或参数的格式不对")
            if len(canonical(args or {})) > MAX_ARGS:
                return Answer(False, f"ADSS 拒绝：参数超过 {MAX_ARGS} 个字符，无法检查。请分成几次调用", "deny")
            d = e.decide(tool, args or {})
            why = "；".join(d.reasons)
            if d.action == "needs_approval":
                return Answer(False, f"ADSS 等待人工确认（{why}）。{e.state.how_to_approve(d.approval)}。"
                                     "批准后，用完全相同的参数重试。不要尝试自行批准。", d.action)
            if d.action == "deny":
                hint = "。需要时，请用户用独立的可信来源核对后，作为新任务重新发起" if d.trust in ("T3", "T4") and d.risk in ("R2", "R3") else ""
                return Answer(False, f"ADSS 拒绝：{why}{hint}", d.action)
            # Trust falls now and not only after the call. The result may never pass through observe(): a crash, a timeout, a
            # plugin without that hook. A second call that runs at the same time must not use the old level either.
            e.audit.extra["phase"] = "expected" if seen else "unseen"
            e.observe(tool, not seen, [])
            return Answer(True, "", "allow")
        return self._run(session, work)

    def observe(self, session: str, tool: str, result, schema: dict | None = None) -> Answer:
        """Clean a result and lower the trust. `result`: a text, or a dict with `content` (MCP blocks) and `structuredContent`.

        `schema`: the output schema that the platform has on file. Its field names survive when the values are blanked.
        """
        try:
            if self.broken:
                raise RuntimeError(self.broken)
            whole = isinstance(result, dict)
            if not whole and not isinstance(result, str):
                raise TypeError("返回内容的格式不对")
            judge = None
            if self.policy.llm_results:
                from security_policies.model_review import judge_content as judge
            text, structured, injected, hits = clean_call(
                result.get("content") if whole else [{"type": "text", "text": result}], result.get("structuredContent") if whole else None,
                self.policy.resource_hosts, judge, schema_names(schema))
        except Exception as e:
            LOG.error("ADSS 无法检查返回内容，已扣留：%s: %s", type(e).__name__, e)
            injected, hits, text = True, [], None  # content that nobody could read counts as the worst

        def work(e: Engine) -> Answer:
            e.audit.extra["phase"] = "seen"
            e.observe(tool, injected, hits, None if text is None else [text, structured])
            if text is None:
                return Answer(False, "ADSS：无法检查工具的返回内容，已扣留", "error")
            if not whole:
                return Answer(True, "", "allow", text)
            return Answer(True, "", "allow", {"content": [{"type": "text", "text": text}], "structuredContent": structured,
                                              "isError": bool(result.get("isError"))})  # a failed action must not look done
        return self._run(session, work)


# ---------- session numbers for platforms that have none ----------

def _mac(user: str, sid: str) -> str:
    return hmac.digest(derive("gate-session"), canonical([user, sid]).encode(), "sha256").hex()


def issue_session(user: str) -> str:
    """A number that the agent platform requests when a conversation starts. The client can only pass it on."""
    if not user.strip():
        raise ValueError("需要用户")
    sid = secrets.token_hex(12)
    return f"{sid}.{_mac(user, sid)}"


def session_for(user: str, token: str | None, merged: bool = False) -> str:
    """merged: all calls of one user are one session, and a number is ignored. That is a setting of the operator.

    A missing number never falls back to it: a client could leave the number out to get away from a session with low trust.
    """
    if not isinstance(user, str) or not user.strip():
        raise ValueError("请求没有经过认证的用户")
    if merged:
        return f"{user}/all"
    sid, _, mac = (token or "").partition(".")
    if not re.fullmatch(r"[0-9a-f]{24}", sid) or not hmac.compare_digest(mac.encode(), _mac(user, sid).encode()):
        raise ValueError("没有会话编号，或编号的签名无效，或编号属于其他用户")
    return f"{user}/{sid}"


def command(a) -> int:
    print(issue_session(a.user))
    return 0


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    s.add_parser("session", help="为一个用户的新对话签发会话编号").add_argument("--user", required=True, help="平台认证后的用户，例如邮箱")
    p.set_defaults(fn=command)
