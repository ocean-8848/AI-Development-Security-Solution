"""K06 model gateway: OpenAI-compatible, and the Anthropic Messages API for Claude Code. Identity, approved and pinned models, data level routing, limits, guardrail, one log.

The caller presents a K12 token for the audience `adss-model-gateway`. Provider keys stay in the vault (K11).
"""
from __future__ import annotations

import re

import ipaddress
import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


from execution_control.agent_stop import StopControl
from execution_control import stop_reasons
from human_approval import reviewers
from inspection_runtime import config_files
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, new_id, today
from security_policies import answer_form, content_inspection, generated_code_inspection, tool_call_intent
from security_policies.model_pinning import FLOATING, pinned
from security_policies.redaction import PII, redact_sensitive
from . import gateway_keys
from .content_policy_checks import ContentChecks
from .message_text import Refused, texts_of, values, walk
from .other_tools import assets, identities, protection, vault

AUDIENCE = "adss-model-gateway"
SCHEMA = """CREATE TABLE IF NOT EXISTS gw_calls(caller TEXT, at REAL);
CREATE TABLE IF NOT EXISTS gw_usage(day TEXT, caller TEXT, tokens INTEGER, PRIMARY KEY(day, caller));
CREATE TABLE IF NOT EXISTS gw_disabled(model TEXT PRIMARY KEY, reason TEXT);
CREATE TABLE IF NOT EXISTS gw_sessions(session TEXT PRIMARY KEY, agent TEXT, trust TEXT, at REAL);"""
TRUST = ("T0", "T1", "T2", "T3", "T4")
PASS = {"temperature", "top_p", "stop", "tools", "tool_choice", "response_format", "seed", "presence_penalty", "frequency_penalty", "reasoning_effort"}
MAX_BODY = 4_000_000


@dataclass
class Target:
    id: str                          # exact upstream model, never an alias such as "latest"
    base_url: str
    max_data_level: str = "L2"
    api_key: str = ""                # vault:// reference
    returns: str = ""                # the name that the provider writes into its answers, when it differs from id
    pinned_by: str = ""              # why an id without a date or number names one model, e.g. a self-hosted file with this hash


def compare_version(target: Target, returned) -> tuple[str, str]:
    """(name in the answer, match | mismatch | unverifiable). It compares names. It does not prove which model did the work:
    the provider writes this name itself. An answer without a name is unverifiable, never a match.

    Routers add or drop the vendor in front, so "a-1" matches "cloud/a-1". "other/a-1" does not."""
    if not isinstance(returned, str) or not returned.strip():
        return "", "unverifiable"
    want, have = ((x.strip().lower()).split("/") for x in (target.returns or target.id, returned))
    n = min(len(want), len(have))
    return printable(returned.strip(), 200), "match" if want[-n:] == have[-n:] else "mismatch"


@dataclass
class Config:
    models: dict[str, list[Target]]  # alias -> targets in order of preference
    callers: dict[str, dict]
    resource_hosts: list[str] = field(default_factory=list)
    require_registered: bool = True
    timeout: float = 120
    norms: tool_call_intent.Norms | None = None  # set: write one intent event per tool call
    norms_mode: str = "observe"        # observe: record only. enforce: withhold an answer with a call that a norm blocks
    trusted_proxies: list[str] = field(default_factory=list)  # only these may say in X-Forwarded-For and X-ADSS-Device where a request came from
    generated_code: str = "observe"    # the same for malicious code and unregistered payment addresses in a tool call
    policy: object = None                # content policy for requests, tool results and answers; the other checks stay on

    @classmethod
    @config_files.named
    def load(cls, path: Path) -> "Config":
        raw = config_files.mapping(path)
        known = {"models", "callers", "resource_hosts", "require_registered", "timeout", "norms", "norms_mode", "generated_code", "trusted_proxies", "content_policy"}
        if unknown := set(raw) - known:
            raise ValueError(f"未知的网关字段：{', '.join(sorted(unknown))}。可以写的字段：{', '.join(sorted(known))}")
        models = {a: [Target(**t) for t in ts] for a, ts in raw["models"].items()}
        for ts in models.values():
            for t in ts:
                if FLOATING.search(t.id) or not (pinned(t.id) or t.pinned_by.strip()):
                    raise ValueError(f"{t.id} 不是固定版本：用带日期或编号的版本，或者在 pinned_by 写明它为什么固定（MDL-12）")
                if t.max_data_level not in ("L1", "L2", "L3", "L4") or (t.api_key and not t.api_key.startswith("vault://")):
                    raise ValueError(f"{t.id}：max_data_level 无效，或 api_key 不是 vault:// 引用")
        if raw.get("norms_mode", "observe") not in ("observe", "enforce") or "norms_mode" in raw and not raw.get("norms"):
            raise ValueError("norms_mode 必须是 observe 或 enforce，并且需要 norms")
        if raw.get("generated_code", "observe") not in generated_code_inspection.MODES:
            raise ValueError("generated_code 必须是 observe 或 enforce")
        for name, c in raw["callers"].items():
            if bad := set(c) - {"models", "rpm", "daily_tokens", "user_rpm", "user_daily_tokens", "max_output", "max_data_level", "images", "injection",
                                 "min_trust", "pseudonymize", "sources", "devices"}:
                raise ValueError(f"{name}：未知字段 {bad}")
            if c.get("min_trust", "T1") not in TRUST:
                raise ValueError(f"{name}：min_trust 必须是 T0–T4")
            if any(k in c and (not isinstance(c[k], list) or not c[k] or not all(isinstance(x, str) and x for x in c[k])) for k in ("sources", "devices")):
                raise ValueError(f"{name}：sources 和 devices 必须是非空的列表。不限制时去掉这一项")  # an empty list must not mean "everybody"
            for x in c.get("sources", []):
                ipaddress.ip_network(x)
        for x in raw.get("trusted_proxies", []):
            ipaddress.ip_network(x)
        return cls(models, raw["callers"], raw.get("resource_hosts") or [], raw.get("require_registered", True), raw.get("timeout", 120),
                   tool_call_intent.Norms.load(Path(path).parent / raw["norms"]) if raw.get("norms") else None,
                   raw.get("norms_mode", "observe"), raw.get("trusted_proxies", []), raw.get("generated_code", "observe"),
                   protection().ContentPolicy.load(Path(path).parent / raw["content_policy"]) if raw.get("content_policy") else None)


def common_causes(cfg: Config) -> list[str]:
    """Aliases whose models would all fail together (MDL-14): one address or one key. The region, the quota and the company behind an address are not in the configuration."""
    out = []
    for alias, ts in cfg.models.items():
        if len(ts) < 2:
            out.append(f"{alias}：没有备用模型")
        elif len({urlsplit(t.base_url).netloc.lower() for t in ts}) == 1:
            out.append(f"{alias}：主备模型都连接同一个地址 {urlsplit(ts[0].base_url).netloc}")
        elif len({t.api_key for t in ts}) == 1 and ts[0].api_key:
            out.append(f"{alias}：主备模型使用同一把密钥")
    return out


def disable_model(model: str, reason: str, case: str = "") -> None:
    """`case`: the containment case that orders it. Every reason has to be lifted before the model is used again."""
    with db(SCHEMA) as c:
        old = c.execute("SELECT reason FROM gw_disabled WHERE model=?", (model,)).fetchone()
        stop_reasons.add("model", model, reason, case, before=old and old[0])
        c.execute("INSERT OR REPLACE INTO gw_disabled VALUES(?,?)", (model, reason))
    emit("model_disabled", "modelgw", model=model, reason=reason, case=case, account=reviewers.account())


def disabled_models() -> set[str]:
    with db(SCHEMA) as c:
        return {r[0] for r in c.execute("SELECT model FROM gw_disabled")}


def enable_model(model: str, by: str, case: str = "") -> list[str]:
    """Lift the reasons of this case, or the ones that people gave by hand. Returns the reasons that still stop the model."""
    reviewers.require(by, "恢复模型", "security", "admin")
    with db(SCHEMA) as c:
        if not (left := stop_reasons.lift("model", model, case)):
            c.execute("DELETE FROM gw_disabled WHERE model=?", (model,))
    emit("model_still_disabled" if left else "model_enabled", "modelgw", model=model, left=left, user=by)
    return left


def _limits(who: dict[str, tuple[int, int]], estimate: int) -> None:
    """who: name -> (requests a minute, tokens a day). Book before the call, so parallel requests cannot pass the limit together."""
    if estimate < 1:
        raise Refused(400, "用量估算无效")
    now, day = time.time(), today().isoformat()
    with db(SCHEMA) as c:
        c.execute("DELETE FROM gw_calls WHERE at<?", (now - 60,))
        for name, (rpm, daily) in who.items():  # a refusal rolls back all of them
            if c.execute("SELECT count(*) FROM gw_calls WHERE caller=?", (name,)).fetchone()[0] >= rpm:
                raise Refused(429, "超过每分钟请求上限")
            used = (c.execute("SELECT tokens FROM gw_usage WHERE day=? AND caller=?", (day, name)).fetchone() or [0])[0]
            if used + estimate > daily:
                raise Refused(429, "超过当日令牌上限")
            c.execute("INSERT INTO gw_calls VALUES(?,?)", (name, now))
            c.execute("INSERT OR REPLACE INTO gw_usage VALUES(?,?,?)", (day, name, used + estimate))


def _settle(who: dict, estimate: int, actual: int) -> None:
    with db(SCHEMA) as c:
        c.executemany("UPDATE gw_usage SET tokens=max(0, tokens+?) WHERE day=? AND caller=?", [(actual - estimate, today().isoformat(), n) for n in who])


LABELS = {"cn_mobile": "手机", "email": "邮箱", "cn_id_card": "身份证", "bank_card": "银行卡"}
_PLACEHOLDER = re.compile(r"\[(?:%s)_\d+\]" % "|".join(LABELS.values()))


class Pseudonyms:
    """Reversible replacement for one request (USE-09). The model sees [手机_1]; the answer gets the real value back.
    The table lives in memory for this request only: it is not logged and not sent. Secrets are never put back."""

    def __init__(self):
        self.fwd: dict[str, str] = {}
        self.back: dict[str, str] = {}

    def replace(self, text: str) -> str:
        for name, _level, pattern, check in PII:
            def sub(m, name=name, check=check):
                v = m.group(0)
                if check and not check(v):
                    return v
                if v not in self.fwd:
                    key = f"[{LABELS[name]}_{sum(k.startswith('[' + LABELS[name]) for k in self.back) + 1}]"
                    self.fwd[v], self.back[key] = key, v
                return self.fwd[v]
            text = pattern.sub(sub, text)
        return text

    def restore(self, text: str) -> str:
        return _PLACEHOLDER.sub(lambda m: self.back.get(m[0], m[0]), text) if self.back else text


class _Inspection:
    """The checks of one request, and what they found so far: the data level before and after the replacement, and the hits.
    With `pseudo`, personal data is replaced by placeholders, not removed."""

    def __init__(self, caller: dict, pseudo: Pseudonyms | None):
        self.caller, self.pseudo = caller, pseudo
        self.before, self.after, self.hits = "L1", "L1", []

    def one(self, text: str, role: str) -> str:
        """Check one string. Returns what may go to the model in its place."""
        if self.pseudo is not None:
            self.before = max(self.before, protection().classify(text).level)
            text = self.pseudo.replace(text)
        r = protection().classify(text)
        self.before, self.after = max(self.before, r.level), max(self.after, r.clean_level)
        self.hits.extend(r.hits)
        # Tool results and retrieved content are data. An instruction in them has no good reason.
        g = content_inspection.check(r.clean, "input")
        inj = [h for h in g.hits if h["type"] == "injection"]
        self.hits.extend({k: h[k] for k in ("type", "name")} | {"role": role} for h in inj)
        if g.action == "block" and (role == "tool" or self.caller.get("injection") == "block"):
            if role != "tool":
                raise Refused(400, "检测到提示注入")
            return g.text
        return r.clean

    def joined(self, parts: list[str], role: str, injection: bool = True) -> str | None:
        """Check text that was split. Returns the block text when the joined text is an injection in data, else None."""
        for glue in ("", " "):
            text = glue.join(parts)
            if redact_sensitive(text)[1]:  # a secret that only appears when the pieces are joined cannot be redacted piece by piece
                raise Refused(400, "分片之间含有敏感数据，无法逐片脱敏")
            r = protection().classify(text)
            self.before, self.after = max(self.before, r.level), max(self.after, r.clean_level)
            if not injection:
                continue
            g = content_inspection.check(text, "input")
            if g.action == "block":
                self.hits.extend({"type": "injection", "name": h["name"], "role": role, "split": True} for h in g.hits if h["type"] == "injection")
                if role == "tool":
                    return g.text
                if self.caller.get("injection") == "block":
                    raise Refused(400, "检测到拆分的提示注入")
        return None

    def message(self, m) -> dict:
        """One message with only the fields that the model gets, each of them checked."""
        if not isinstance(m, dict) or m.get("role") not in ("system", "developer", "user", "assistant", "tool"):
            raise Refused(400, "消息格式无效")
        role = m["role"]
        m = {k: m[k] for k in ("role", "content", "tool_calls", "tool_call_id", "name") if k in m}
        c = m.get("content")
        if isinstance(c, str):
            m["content"] = self.one(c, role)
        elif isinstance(c, list):
            m["content"] = self.content_parts(c, role)
        elif c is not None:
            raise Refused(400, "消息格式无效")
        for k in ("name", "tool_call_id"):
            if k in m:
                if not isinstance(m[k], str):
                    raise Refused(400, "消息格式无效")
                m[k] = self.one(m[k], role)
        if m.get("tool_calls"):
            if not isinstance(m["tool_calls"], list):
                raise Refused(400, "消息格式无效")
            m["tool_calls"] = walk(m["tool_calls"], lambda t: self.one(t, "assistant"))
        return m

    def content_parts(self, content: list, role: str) -> list[dict]:
        """The parts of one message, each alone and then the text of all of them together."""
        parts = []
        for p in content:
            if not isinstance(p, dict):
                raise Refused(400, "消息格式无效")
            if p.get("type") == "text":
                if not isinstance(p.get("text"), str):
                    raise Refused(400, "消息格式无效")
                parts.append({"type": "text", "text": self.one(p["text"], role)})
            elif self.caller.get("images"):
                parts.append(walk(p, lambda t: self.one(t, role)))
            else:
                raise Refused(400, "图片和文件无法检查，这个调用方没有获准发送")
        texts = [p["text"] for p in parts if p.get("type") == "text"]
        if len(texts) > 1 and (blocked := self.joined(texts, role)):
            parts = [{"type": "text", "text": blocked}]
        return parts

    def across_fields(self, sent: dict) -> list[str]:
        """Tool descriptions and other fields: a secret or an instruction split over them. Returns their texts."""
        fields = values(sent)
        texts = [v for _, v in fields]
        if len(texts) > 1:
            self.joined(texts, "tools")
        by_name: dict[str, list[str]] = {}
        for k, v in fields:
            by_name.setdefault(k, []).append(v)
        for same in by_name.values():  # the same field of several tools, with other fields in between
            if 1 < len(same) < len(texts):
                self.joined(same, "tools")
        return texts

    def across_messages(self, out: list[dict], extra_texts: list[str]) -> list[dict]:
        """A secret or an instruction split over several messages, or over messages and tool descriptions. Returns the messages that may be sent."""
        texts = [t for m in out for t in texts_of(m.get("content"))]
        if len(texts) + len(extra_texts) > 1:
            self.joined(texts + extra_texts, "request", injection=False)
        own = [t for m in out if m["role"] != "tool" for t in texts_of(m.get("content"))]
        if len(own) > 1 and self.caller.get("injection") == "block":
            self.joined(own, "user")  # refuses an instruction split over the caller's own messages
        tool_texts = [t for m in out if m["role"] == "tool" for t in texts_of(m.get("content"))]
        if len(tool_texts) > 1 and (blocked := self.joined(tool_texts, "tool")):
            out = [m | {"content": blocked} if m["role"] == "tool" else m for m in out]
        return out


def _inspect(messages: list, caller: dict, extra: dict | None = None,
             pseudo: Pseudonyms | None = None) -> tuple[list, dict, str, str, list[dict]]:
    """Return (redacted messages, redacted pass-through fields, level before, level after, hits).

    Every string that reaches the model is checked: message text, text parts, names, tool call ids and arguments,
    and the pass-through fields (tools, response_format, stop). Text split over parts or messages is joined and checked again.
    """
    x = _Inspection(caller, pseudo)
    out = [x.message(m) for m in messages]
    sent = walk(extra or {}, lambda t: x.one(t, "tools"))
    out = x.across_messages(out, x.across_fields(sent))
    return out, sent, x.before, x.after, x.hits


def _guard_output(x, allow: list[str], hits: list[dict]):
    """Check every string of the answer that reaches the caller: content, content parts and tool call arguments."""
    def one(text: str) -> str:
        g = content_inspection.check(text, "output", allow)
        hits.extend(g.hits)
        return g.text
    return walk(x, one)


def _thoughts(content) -> list[dict]:
    return [p for p in content if isinstance(p, dict) and p.get("type") in ("thinking", "reasoning", "redacted_thinking")] if isinstance(content, list) else []


def _client_form(raw: dict) -> dict:
    """The answer as a chat message, whatever form the provider gave its tool calls: the clients of both interfaces get them, and every check reads them.
    Thinking does not go to the client."""
    a = answer_form.read(raw)
    content = raw.get("content")
    if isinstance(content, list):
        rest = [p for p in content if isinstance(p, dict) and p.get("type") not in answer_form.CALLS and p not in _thoughts(content)]
        content = "".join(a.text) if all(p.get("type") == "text" for p in rest) else rest
    calls = raw.get("tool_calls") if len(a.calls) == len(raw.get("tool_calls") or []) else answer_form.tool_calls(a)
    calls = [c if not isinstance(c, dict) or c.get("id") else c | {"id": new_id("call")} for c in calls or []]
    return {"role": raw.get("role", "assistant"), "content": content} | ({"tool_calls": calls} if calls else {})


def _session_known(session: str) -> bool:
    with db(SCHEMA) as c:
        return bool(c.execute("SELECT 1 FROM gw_sessions WHERE session=?", (session,)).fetchone())


def _session_trust(agent: str, session: str, seen: str) -> str:
    """The trust level of a session only gets worse. The caller reports it (X-ADSS-Trust) and can lie downwards, so the gateway keeps
    the worst level it has seen for the session, the caller's configured floor, and T4 once it has found an injection."""
    with db(SCHEMA) as c:
        r = c.execute("SELECT agent, trust FROM gw_sessions WHERE session=?", (session,)).fetchone()
        if r and r["agent"] != agent:
            raise Refused(403, "会话编号属于另一个调用方")
        worst = max(seen, r["trust"] if r else "T0")
        c.execute("INSERT OR REPLACE INTO gw_sessions VALUES(?,?,?,?)", (session, agent, worst, time.time()))
    return worst


def _data_limit(t: Target) -> str:
    """The stricter of this configuration and the asset card, which carries the limit of the vendor assessment (MDL-03)."""
    try:
        return min(t.max_data_level, assets().data_limit(assets().get(t.id)["card"]))
    except assets().AssetError:  # only when the configuration does not require registered models
        return t.max_data_level


def _inside(address: str, nets: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return any(ip in ipaddress.ip_network(n) for n in nets)


def origin(cfg: Config, peer: str, headers) -> tuple[str, str]:
    """(address, device) of a request. A header counts only when one of our proxies sent the request: a client can write anything into it."""
    if not _inside(peer, cfg.trusted_proxies):
        return peer, ""
    hops = [h.strip() for h in headers.get("x-forwarded-for", "").split(",") if h.strip()]
    return next((h for h in reversed(hops) if not _inside(h, cfg.trusted_proxies)), peer), headers.get("x-adss-device", "")[:100]


def network(address: str) -> str:
    """The /24 or /48 of an address: the log does not need more to see that somebody is suddenly elsewhere."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False))


def _content_checks(cfg: Config, user: str, subject: str, agent: str, alias: str) -> ContentChecks:
    try:
        return ContentChecks(cfg.policy, cfg.policy.who(user, agent, alias), subject)
    except ValueError as e:  # deactivated since the token was checked
        raise Refused(403, str(e)) from e


@dataclass
class _Call:
    """One model call on its way through the steps of handle(). Each step writes down what it decided, and the next ones read it."""
    cfg: Config
    body: dict
    session: str                     # as the client named it, empty when it did not
    claimed: str                     # the trust level that the client reports
    log: dict                        # goes into the audit log at the end, also when the call is refused
    running: str = ""                # number of the call for the Kill Switch. handle() ends it
    claims: dict = field(default_factory=dict)
    agent: str = ""
    person: bool = False             # the token is for a person, not for an agent that works on its own
    alias: str = ""
    caller: dict = field(default_factory=dict)
    content: ContentChecks | None = None
    pseudo: Pseudonyms | None = None
    messages: list = field(default_factory=list)  # what goes to the model. body has the original
    extra: dict = field(default_factory=dict)
    before: str = "L1"               # data level of the original, and of what goes to the model
    after: str = "L1"
    sid: str = ""                    # the session that this call belongs to, also when the client named none
    validity: dict = field(default_factory=dict)  # model -> what the asset inventory says about it
    errors: list[str] = field(default_factory=list)  # why the models before the last one gave no answer
    usage: dict = field(default_factory=dict)


def _identify(call: _Call, token: str, source: str) -> None:
    """Who calls, and may they call at all now. From here on, a stop of the agent sees this call."""
    from conversation_records import conversation_sessions
    log = call.log
    try:
        claims = identities().check(token, AUDIENCE, "model:invoke")
    except (identities().IdentityError, ValueError) as e:
        raise Refused(401, str(e)) from e
    call.claims, call.agent = claims, claims["act"]["sub"]
    call.person = identities().for_person(claims)  # an agent that works on its own can hand work to another: then sub is an agent as well
    log |= {"agent": call.agent, "user": conversation_sessions.pseudonym(claims["sub"]) if call.person else claims["sub"]}
    log |= {"subject": log["user"], "network": network(source)}
    if gateway_keys.blocked(claims["sub"]):
        raise Refused(403, "这个人的网关密钥已停用，请联系安全团队")
    call.running = StopControl().begin(call.agent, "模型调用")
    if reason := StopControl().killed(call.agent):
        raise Refused(403, f"Kill Switch 已启用：{reason}")


def _allow(call: _Call, translate, source: str, device: str) -> None:
    """The caller may use this model from this place, and the request has messages."""
    if translate is not None:
        call.log["protocol"] = "anthropic"
        call.body, call.log["dropped"] = translate(call.body)
    caller = call.cfg.callers.get(call.agent)
    alias = call.body.get("model")
    if caller is None or alias not in caller.get("models", []) or alias not in call.cfg.models:
        raise Refused(403, f"没有获准使用模型 {alias}")
    if "sources" in caller and not _inside(source, caller["sources"]) or "devices" in caller and device not in caller["devices"]:
        call.log["outside"] = True
        raise Refused(403, "请求不是来自允许的地址或设备")
    if not isinstance(call.body.get("messages"), list) or not call.body["messages"]:
        raise Refused(400, "需要 messages")
    call.caller, call.alias = caller, alias


def _check_request(call: _Call) -> None:
    """What may go to the model: the redacted text, its data level, and the trust level of the session."""
    from conversation_records import conversation_sessions
    cfg, body, caller, log = call.cfg, call.body, call.caller, call.log
    call.pseudo = Pseudonyms() if caller.get("pseudonymize") else None
    given, extra = body["messages"], {k: v for k, v in body.items() if k in PASS}
    if cfg.policy:  # on the original text: _inspect would already have removed the secrets that a rule can block
        call.content = content = _content_checks(cfg, call.claims["sub"] if call.person else "", log["user"] if call.person else "", call.agent, call.alias)
        given = content.request(given, ("rules",))
        extra = walk(extra, lambda t: content.one(t, "system").text)  # tool definitions: written by the application, like the system prompt
    call.messages, call.extra, call.before, call.after, hits = _inspect(given, caller, extra, call.pseudo)
    # Without a number from the client, the history says which session this is. A past that this gateway never saw has no record of its source: T4 (AGT-09)
    call.sid, seen_before = (call.session, _session_known(call.session) or not conversation_sessions.past(body["messages"])) if call.session else conversation_sessions.locate(call.claims["sub"], call.agent, body["messages"])
    log |= {"session": call.sid, "history_known": seen_before}
    log["trust"] = _session_trust(call.agent, call.sid, max(call.claimed, caller.get("min_trust", "T1"),
                                                            "T4" if not seen_before or any(h["type"] == "injection" for h in hits) else "T0"))
    log |= {"data_level": call.before, "sent_level": call.after, "hits": sorted({f"{h['type']}:{h['name']}" for h in hits})}
    if call.after > caller.get("max_data_level", "L3"):
        raise Refused(403, f"内容为 {call.after}，超过这个调用方的上限")


def _choose_targets(call: _Call) -> list[Target]:
    """The models behind the alias that are approved, not disabled, and may see this data level, in order of preference."""
    models = call.cfg.models[call.alias]
    off = disabled_models()
    call.validity = {t.id: assets().validity(t.id, "model") for t in models}
    usable = [t for t in models if t.id not in off and (not call.cfg.require_registered or call.validity[t.id].ok)]
    targets = [t for t in usable if _data_limit(t) >= call.after]
    if not targets:
        raise Refused(403 if usable else 503, f"没有获准处理 {call.after} 数据的模型" if usable else "没有可用的已批准模型")
    return targets


def _book(call: _Call) -> tuple[int, dict, int]:
    """Returns (output limit, who pays, estimated tokens). The estimate is booked, so the caller has to settle it."""
    caller, agent = call.caller, call.agent
    asked = call.body.get("max_tokens", call.body.get("max_completion_tokens"))
    asked = 1024 if asked is None else asked
    if isinstance(asked, bool) or not isinstance(asked, int) or asked < 1:
        raise Refused(400, "max_tokens 必须是正整数")  # a negative value would lower the booked usage
    limit = min(asked, int(caller.get("max_output", 4096)))
    estimate = max(1, len(json.dumps(call.messages, ensure_ascii=False)) // 2 + limit)
    who = {agent: (caller.get("rpm", 30), caller.get("daily_tokens", 200_000))}
    if call.person:  # a browser can hold this token, so one user must not spend the budget of the application (IAM-17)
        who[f"{agent}|{call.claims['sub']}"] = (caller.get("user_rpm", 10), caller.get("user_daily_tokens", who[agent][1]))
    _limits(who, estimate)
    return limit, who, estimate


def _ask_model(call: _Call, targets: list[Target]) -> tuple[dict, object]:
    """Returns (answer, its message) of the model. Whatever happens, the booked usage is settled: with nothing when no answer came."""
    limit, who, estimate = _book(call)
    used = 0
    try:
        if call.content:  # the classifier costs money: only after the limits, and it sees the redacted text
            call.messages = call.content.request(call.messages, ("classifier",))
        data, msg = _first_answer(call, targets, call.extra | {"messages": call.messages, "max_tokens": limit})
        if call.log.get("version_check") == "mismatch":  # not there when every model was disabled after the choice
            emit("model_version_mismatch", "modelgw", **{k: call.log[k] for k in ("id", "session", "agent", "user", "model", "model_returned")})
        if data is None:
            raise Refused(502, f"上游模型失败：{'、'.join(call.errors)}")
        call.usage = data.get("usage") or {}
        total = call.usage.get("total_tokens") if isinstance(call.usage, dict) else None
        used = total if isinstance(total, int) and not isinstance(total, bool) and total > 0 else estimate  # never book less than nothing
    finally:
        _settle(who, estimate, used)
    return data, msg


def _first_answer(call: _Call, targets: list[Target], sent: dict) -> tuple[dict | None, object]:
    """Ask one model after the other until one answers. (None, None) when none did; call.errors says why."""
    import httpx2
    for t in targets:
        _still_allowed(call.agent)
        if t.id in disabled_models():
            call.errors.append("已停用")
            continue
        # The answer of today goes into the log: UC-10 must not judge this call again by the approval of a later day
        call.log |= {"model": t.id, "model_validity": call.validity[t.id].reason, "key": t.api_key.removeprefix("vault://"), "model_returned": "", "version_check": "unverifiable"}
        try:
            headers = {"Authorization": f"Bearer {vault().resolve(t.api_key, 'adss-model-gateway')}"} if t.api_key else {}
            r = httpx2.post(f"{t.base_url.rstrip('/')}/chat/completions", json=sent | {"model": t.id}, headers=headers, timeout=call.cfg.timeout)
            if r.status_code == 200:
                data = r.json()
                msg = data["choices"][0]["message"]
                call.log["model_returned"], call.log["version_check"] = compare_version(t, data.get("model"))
                return data, msg
            call.errors.append(str(r.status_code))
            if r.status_code in (400, 413, 422):  # the request is at fault; another model will not help
                break
        except (httpx2.HTTPError, ValueError, KeyError, IndexError, vault().SecretError) as e:
            call.errors.append(type(e).__name__)
    return None, None


def _still_allowed(agent: str) -> None:
    """Before each request that goes out, also before the next provider: the one before may have taken minutes."""
    if reason := StopControl().killed(agent):
        raise Refused(403, f"Kill Switch 已启用：{reason}")
    try:
        identities().usable(agent)
    except identities().IdentityError as e:
        raise Refused(401, str(e)) from e


def _check_answer(call: _Call, data: dict, msg) -> tuple[dict, str | None]:
    """Returns (the message that the client may see, why the answer ended)."""
    cfg, log, content, withheld = call.cfg, call.log, call.content, False
    out_hits: list[dict] = []
    if not isinstance(msg, dict):
        raise Refused(502, "上游模型返回的格式无效")
    raw = _guard_output(msg, cfg.resource_hosts, out_hits)
    if content:  # before the output check, which would already have shortened what a rule looks for
        shown, withheld = content.answer(_client_form(msg), call.messages)
        msg = _guard_output(shown, cfg.resource_hosts, out_hits)
    else:
        msg = _client_form(raw)
    if call.pseudo is not None:  # after the output check: the person's own data coming back is not a leak
        _restore_personal_data(call.pseudo, msg)
        log["pseudonyms"] = len(call.pseudo.back)
    finish = "content_filter" if withheld else data["choices"][0].get("finish_reason")
    code, decision = _generated_code(raw, _client_form(raw) if withheld else msg), "withheld" if withheld else "allow"
    if generated_code_inspection.report(code, "modelgw", cfg.generated_code, id=log["id"], session=call.sid, agent=call.agent, subject=log["user"]):
        msg, finish, decision = generated_code_inspection.refusal(code), "stop", "withheld"  # the history of the client will hold this text, so the session does too
    log |= {"tokens_in": call.usage.get("prompt_tokens", 0), "tokens_out": call.usage.get("completion_tokens", 0), "fallbacks": call.errors,
            "output_hits": sorted({f"{h['type']}:{h['name']}" for h in out_hits}), "code_hits": sorted({h["name"] for h in code}), "decision": decision}
    return msg, finish


def _restore_personal_data(pseudo: Pseudonyms, msg: dict) -> None:
    """Put the real values back, in the text and in the arguments of the tool calls."""
    if isinstance(msg.get("content"), str):
        msg["content"] = pseudo.restore(msg["content"])
    for t in msg.get("tool_calls") or []:
        f = t.get("function") if isinstance(t, dict) else None
        if isinstance(f, dict) and isinstance(f.get("arguments"), str):
            f["arguments"] = pseudo.restore(f["arguments"])


def _generated_code(raw: dict, made: dict) -> list[dict]:
    """Malicious code in the answer. Also in what the client does not get, such as thinking: it shows what the model was up to.
    `made` has the text and the calls with the real values."""
    text = made.get("content")
    blocks = _thoughts(raw.get("content")) + (text if isinstance(text, list) else [{"type": "text", "text": text}])
    rest = {k: v for k, v in raw.items() if k not in ("content", "tool_calls", "function_call")}
    return generated_code_inspection.inspect_answer(rest | {"content": blocks, "tool_calls": made.get("tool_calls")})


def _record_turn(call: _Call, msg: dict, clean: dict) -> None:
    """Write down what the answer wants to do. When a norm blocks one of its tool calls and the norms are enforced, a refusal takes its place in `clean`."""
    from conversation_records import conversation_sessions
    cfg, log, sub, original = call.cfg, call.log, call.claims["sub"], call.body["messages"]
    if cfg.norms:
        try:  # the original messages: the client sends the same ones again, not the redacted copy
            seen = conversation_sessions.record(cfg.norms, sub, call.agent, call.session, original, msg, log["trust"], call.before,
                                                enforce=cfg.norms_mode == "enforce", sess=call.sid)
        except Exception as e:  # recording must not take an answer away from the user; the gap itself is visible
            emit("intent_error", "modelgw", id=log["id"], session=call.sid, subject=conversation_sessions.pseudonym(sub), agent=call.agent, error=type(e).__name__)
            seen = tool_call_intent.check_calls(cfg.norms, msg.get("tool_calls"))  # the rules need no database, so a broken one does not open the gate
        if cfg.norms_mode == "enforce" and any(x["verdict"] == "block" for x in seen):
            log["decision"] = "withheld"
            clean["choices"] = [{"index": 0, "finish_reason": "stop", "message": tool_call_intent.refusal(seen)}]
    elif not call.session:
        try:
            conversation_sessions.follow(sub, call.agent, call.sid, original, msg)
        except Exception as e:  # the same as above: the answer goes out, and the log says that the next request will not find this session
            emit("session_error", "modelgw", id=log["id"], session=call.sid, agent=call.agent, error=type(e).__name__)


def handle(cfg: Config, token: str, body: dict, trust: str = "T1", session: str = "", translate=None, source: str = "", device: str = "") -> tuple[dict, str]:
    """One chat completion. Returns (OpenAI response, upstream model). `translate` turns another protocol's request into this one,
    after the caller is known, so a refused request of any protocol is in the log."""
    # The steps below use both. Loaded here, before the clock starts: the first call must not look slow in the log
    import conversation_records.conversation_sessions  # noqa: F401
    import httpx2  # noqa: F401
    start, rid = time.time(), new_id("MC")
    claimed = trust if trust in TRUST else "T4"
    log = {"id": rid, "session": session, "trust": claimed, "trust_claimed": trust if trust in TRUST else "invalid", "agent": "", "user": "",
           "model": "", "data_level": "L1"}
    call = _Call(cfg, body, session, claimed, log)
    try:
        _identify(call, token, source)
        _allow(call, translate, source, device)
        _check_request(call)
        data, msg = _ask_model(call, _choose_targets(call))
        msg, finish = _check_answer(call, data, msg)
        clean = {"id": rid, "object": "chat.completion", "created": int(start), "model": call.alias, "usage": call.usage,
                 "choices": [{"index": 0, "finish_reason": finish,
                              "message": {k: v for k, v in msg.items() if k in ("role", "content", "tool_calls")}}]}
        _record_turn(call, msg, clean)
        return clean, log["model"]
    except Refused as e:
        log |= {"decision": "deny", "reason": str(e), "status": e.status}
        raise
    finally:
        if call.running:
            StopControl().end(call.running)
        if call.content:
            log["policy_hits"] = call.content.record(id=rid, session=log["session"])
        emit("model_call", "modelgw", **log, latency_ms=round((time.time() - start) * 1000))


# ---------- Anthropic Messages API (/v1/messages) ----------
# Claude Code and other Anthropic clients speak this protocol. The request is translated to the internal (OpenAI) form, so every check in
# handle() runs on it: identity, kill switch, DLP and replacement, data level routing, limits, output check and the log.

ANTHROPIC_PASS = {"temperature", "top_p"}
STOP = {"stop": "end_turn", "length": "max_tokens", "tool_calls": "tool_use", "function_call": "tool_use", "content_filter": "refusal"}
ERROR_TYPES = {400: "invalid_request_error", 401: "authentication_error", 403: "permission_error", 404: "not_found_error",
               413: "request_too_large", 429: "rate_limit_error"}


def _text_of(content) -> str:
    """A tool_result's content: a string, or text blocks. Anything else cannot be checked."""
    if isinstance(content, str):
        return content
    out = []
    for b in content or []:
        if not isinstance(b, dict) or b.get("type") != "text":
            raise Refused(400, "工具结果中只能有文本：图片和文件无法检查")
        out.append(str(b.get("text", "")))
    return "\n".join(out)


def _image(b: dict) -> dict:
    src = b.get("source") or {}
    if src.get("type") == "base64":
        return {"type": "image_url", "image_url": {"url": f"data:{src.get('media_type')};base64,{src.get('data', '')}"}}
    if src.get("type") == "url":
        return {"type": "image_url", "image_url": {"url": src.get("url", "")}}
    raise Refused(400, "不支持的图片来源")


def from_anthropic(body: dict) -> tuple[dict, list[str]]:
    """Anthropic request -> internal request, and what was left out. Thinking blocks, cache marks and server tools have no internal form."""
    dropped: set[str] = set()
    if not isinstance(body.get("messages"), list) or not body["messages"]:
        raise Refused(400, "需要 messages")
    if not isinstance(body.get("max_tokens"), int) or body["max_tokens"] < 1:
        raise Refused(400, "需要 max_tokens")
    msgs = []
    system = body.get("system")
    if system:
        msgs.append({"role": "system", "content": system if isinstance(system, str) else _text_of(system)})
    for m in body["messages"]:
        if not isinstance(m, dict) or m.get("role") not in ("user", "assistant", "system"):
            raise Refused(400, "消息格式无效")
        content = m.get("content")
        if isinstance(content, str):
            msgs.append({"role": m["role"], "content": content})
            continue
        if not isinstance(content, list):
            raise Refused(400, "消息格式无效")
        parts, calls, results = [], [], []
        for b in content:
            kind = b.get("type") if isinstance(b, dict) else None
            if kind == "text":
                parts.append({"type": "text", "text": str(b.get("text", ""))})
            elif kind == "image":
                parts.append(_image(b))
            elif kind == "tool_use" and m["role"] == "assistant":
                calls.append({"id": str(b.get("id", "")), "type": "function",
                              "function": {"name": str(b.get("name", "")), "arguments": json.dumps(b.get("input") or {}, ensure_ascii=False)}})
            elif kind == "tool_result" and m["role"] == "user":
                text = _text_of(b.get("content"))
                results.append({"role": "tool", "tool_call_id": str(b.get("tool_use_id", "")),
                                "content": ("[工具报错] " if b.get("is_error") else "") + text})
            elif kind in ("thinking", "redacted_thinking"):
                dropped.add("thinking")
            else:
                raise Refused(400, f"不支持的内容块：{kind}。文件和服务端工具的结果无法检查")
        msgs += results  # tool results must follow the assistant message that called the tools
        if parts or calls:
            msg = {"role": m["role"], "content": parts if any(p["type"] != "text" for p in parts) else "\n".join(p["text"] for p in parts)}
            if calls:
                msg["tool_calls"] = calls
            msgs.append(msg)
    out = {"model": body.get("model"), "messages": msgs, "max_tokens": body["max_tokens"]} | {k: body[k] for k in ANTHROPIC_PASS if k in body}
    if body.get("stop_sequences"):
        out["stop"] = body["stop_sequences"]
    tools = []
    for t in body.get("tools") or []:
        if isinstance(t, dict) and "input_schema" in t and t.get("type") in (None, "custom"):
            tools.append({"type": "function", "function": {"name": t.get("name"), "description": t.get("description", ""), "parameters": t["input_schema"]}})
        else:
            dropped.add(f"tool:{t.get('type') if isinstance(t, dict) else t}")  # runs at the provider, outside the company's egress control
    if tools:
        out["tools"] = tools
    choice = body.get("tool_choice") or {}
    if tools and choice.get("type") in ("auto", "any", "tool", "none"):
        out["tool_choice"] = {"auto": "auto", "any": "required", "none": "none"}.get(choice["type"]) or \
            {"type": "function", "function": {"name": choice.get("name")}}
    dropped |= {k for k in ("thinking", "top_k", "cache_control", "metadata", "output_config", "service_tier") if k in body}
    return out, sorted(dropped)


def to_anthropic(out: dict) -> dict:
    ch = out["choices"][0]
    msg, blocks = ch["message"], []
    if isinstance(msg.get("content"), str) and msg["content"]:
        blocks.append({"type": "text", "text": msg["content"]})
    for t in msg.get("tool_calls") or []:
        try:
            args = json.loads(t["function"].get("arguments") or "{}")
        except ValueError as e:
            raise Refused(502, "上游返回的工具参数不是 JSON") from e
        blocks.append({"type": "tool_use", "id": t.get("id") or new_id("toolu"), "name": t["function"]["name"], "input": args})
    usage = out.get("usage") or {}
    stop = STOP.get(ch.get("finish_reason"), "end_turn")
    if stop == "end_turn" and any(b["type"] == "tool_use" for b in blocks):
        stop = "tool_use"
    return {"id": "msg_" + out["id"], "type": "message", "role": "assistant", "model": out["model"], "content": blocks,
            "stop_reason": stop, "stop_sequence": None,
            "usage": {"input_tokens": usage.get("prompt_tokens", 0), "output_tokens": usage.get("completion_tokens", 0)}}


def anthropic_events(m: dict) -> str:
    """The whole answer as one stream: the output check needs the complete text before anything is sent."""
    ev = [("message_start", {"message": m | {"content": [], "stop_reason": None, "usage": {"input_tokens": m["usage"]["input_tokens"], "output_tokens": 0}}})]
    for i, b in enumerate(m["content"]):
        if b["type"] == "text":
            ev += [("content_block_start", {"index": i, "content_block": {"type": "text", "text": ""}}),
                   ("content_block_delta", {"index": i, "delta": {"type": "text_delta", "text": b["text"]}})]
        else:
            ev += [("content_block_start", {"index": i, "content_block": b | {"input": {}}}),
                   ("content_block_delta", {"index": i, "delta": {"type": "input_json_delta", "partial_json": json.dumps(b["input"], ensure_ascii=False)}})]
        ev.append(("content_block_stop", {"index": i}))
    ev += [("message_delta", {"delta": {"stop_reason": m["stop_reason"], "stop_sequence": None}, "usage": {"output_tokens": m["usage"]["output_tokens"]}}),
           ("message_stop", {})]
    return "".join(f"event: {t}\ndata: {json.dumps({'type': t} | d, ensure_ascii=False)}\n\n" for t, d in ev)


def anthropic_token(headers) -> str:
    """Claude Code sends ANTHROPIC_API_KEY as x-api-key and ANTHROPIC_AUTH_TOKEN as a bearer token. Both carry a K12 token here."""
    return (headers.get("x-api-key") or headers.get("authorization", "").removeprefix("Bearer ")).strip()


async def _read_json(request) -> dict:
    """The body of a request. It stops reading when there is too much of it."""
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise Refused(413, "内容过大")
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise Refused(400, "不是有效的 JSON 对象")
    return data


def openai_events(out: dict) -> str:
    """The answer as a stream. The output check needs the whole text, so the answer arrives in one chunk."""
    ch = out["choices"][0]
    delta = dict(ch["message"])
    if delta.get("tool_calls"):
        delta["tool_calls"] = [{"index": i, **t} for i, t in enumerate(delta["tool_calls"])]
    base = {k: out[k] for k in ("id", "created", "model")} | {"object": "chat.completion.chunk"}
    events = [base | {"choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
              base | {"choices": [{"index": 0, "delta": {}, "finish_reason": ch["finish_reason"]}], "usage": out["usage"]}]
    return "".join(f"data: {json.dumps(e, ensure_ascii=False)}\n\n" for e in events) + "data: [DONE]\n\n"


def _openai_routes(cfg: Config, bad_host) -> list:
    """/v1/chat/completions and /v1/models, with errors in the form of OpenAI."""
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    error = lambda status, text: JSONResponse({"error": {"message": f"ADSS：{text}", "type": "adss_policy"}}, status)

    async def chat(request):
        if bad_host(request):
            return error(421, "Host 无效")
        try:
            data = await _read_json(request)
        except Refused as e:
            return error(e.status, str(e))
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        try:
            out, _ = await run_in_threadpool(handle, cfg, token, data, request.headers.get("x-adss-trust", "T1"),
                                             request.headers.get("x-adss-session", "")[:64], None, *origin(cfg, request.client.host if request.client else "", request.headers))
        except Refused as e:
            return error(e.status, str(e))
        except (ValueError, TypeError, KeyError, AttributeError):
            return error(400, "请求格式无效")
        if data.get("stream"):
            return Response(openai_events(out), media_type="text/event-stream")
        return JSONResponse(out)

    async def models(request):
        if bad_host(request):
            return error(421, "Host 无效")
        try:
            c = identities().check(request.headers.get("authorization", "").removeprefix("Bearer ").strip(), AUDIENCE, "model:invoke")
        except ValueError as e:
            return error(401, str(e))
        return JSONResponse({"object": "list", "data": [{"id": m, "object": "model"} for m in cfg.callers.get(c["act"]["sub"], {}).get("models", [])]})

    return [Route("/v1/chat/completions", chat, methods=["POST"]), Route("/v1/models", models)]


def _anthropic_routes(cfg: Config, bad_host) -> list:
    """/v1/messages and its count_tokens, with errors in the form of Anthropic."""
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    error = lambda status, text: JSONResponse({"type": "error", "error": {"type": ERROR_TYPES.get(status, "api_error"), "message": f"ADSS：{text}"}}, status)

    async def messages(request):
        if bad_host(request):
            return error(421, "Host 无效")
        try:
            data = await _read_json(request)
            out, _ = await run_in_threadpool(handle, cfg, anthropic_token(request.headers), data, request.headers.get("x-adss-trust", "T1"),
                                             request.headers.get("x-adss-session", "")[:64], from_anthropic, *origin(cfg, request.client.host if request.client else "", request.headers))
            m = to_anthropic(out)
        except Refused as e:
            return error(e.status, str(e))
        except (ValueError, TypeError, KeyError, AttributeError):
            return error(400, "请求格式无效")
        if data.get("stream"):
            return Response(anthropic_events(m), media_type="text/event-stream")
        return JSONResponse(m)

    async def count_tokens(request):
        """An estimate, the same one the limits use. Nothing is sent upstream."""
        if bad_host(request):
            return error(421, "Host 无效")
        try:
            data = await _read_json(request)
            identities().check(anthropic_token(request.headers), AUDIENCE, "model:invoke")
        except Refused as e:
            return error(e.status, str(e))
        except (identities().IdentityError, ValueError) as e:
            return error(401, str(e))
        try:
            body, _ = from_anthropic(data | {"max_tokens": 1})
        except Refused as e:
            return error(e.status, str(e))
        except (TypeError, KeyError, AttributeError):
            return error(400, "请求格式无效")
        return JSONResponse({"input_tokens": len(json.dumps(body["messages"] + body.get("tools", []), ensure_ascii=False)) // 2})

    return [Route("/v1/messages", messages, methods=["POST"]), Route("/v1/messages/count_tokens", count_tokens, methods=["POST"])]


def app(cfg: Config, port: int | None = None):
    from starlette.applications import Starlette

    from security_policies.content_inspection import local_hosts
    hosts = local_hosts(port)
    bad_host = lambda request: hosts is not None and request.headers.get("host") not in hosts
    return Starlette(routes=[*_openai_routes(cfg, bad_host), *_anthropic_routes(cfg, bad_host)])


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("serve")
    x.add_argument("config", type=Path)
    x.add_argument("--host", default="127.0.0.1", help="监听的地址。只在容器中写 0.0.0.0，再由容器的端口映射决定谁能访问")
    x.add_argument("--port", type=int, default=8791)
    s.add_parser("check", help="列出主备模型会一起失效的别名（MDL-14）").add_argument("config", type=Path)
    gateway_keys.arguments(s.add_parser("gateway-key", help="停用一个人的全部网关密钥，并核实"))
    x = s.add_parser("disable")
    x.add_argument("model")
    x.add_argument("--reason", required=True)
    x = s.add_parser("enable", help="解除人工停用")
    x.add_argument("model")
    x.add_argument("--by", required=True, help="安全人员，本人在终端登录")

    def run(a) -> int:
        if a.action == "serve":
            import uvicorn
            from conversation_records import conversation_sessions
            cfg = Config.load(a.config)
            for problem in cfg.policy.problems(cfg.callers, cfg.models) if cfg.policy else ():
                print(f"内容策略：{problem}", file=sys.stderr)
            served = app(cfg, a.port)
            conversation_sessions.keep_purging()
            uvicorn.run(served, host=a.host, port=a.port, log_level="warning")
        elif a.action == "gateway-key":
            return gateway_keys.run(a)
        elif a.action == "check":
            found = common_causes(Config.load(a.config))
            print("\n".join(found) or "没有发现共用的地址或密钥。供应商、区域和配额要人工核对")
            return 1 if found else 0
        elif a.action == "disable":
            disable_model(a.model, a.reason)
        elif reviewers.login(a.by) and (left := enable_model(a.model, a.by)):
            print(f"人工停用已解除，但模型仍然停用：{'；'.join(printable(x, 200) for x in left)}。处置单用 incident-response containment undo <处置编号> --by <人员> 解除")
            return 1
        return 0
    p.set_defaults(fn=run)
