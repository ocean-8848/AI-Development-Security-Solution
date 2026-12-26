"""K06 model gateway: OpenAI-compatible, and the Anthropic Messages API for Claude Code. Identity, approved and pinned models, data level routing, limits, guardrail, one log.

The caller presents a K12 token for the audience `adss-model-gateway`. Provider keys stay in the vault (K11).
"""
from __future__ import annotations

import re

import json
import time
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

from . import assets, contentpolicy, dlp, guard, identity, intent, secretstore
from .store import db, emit, new_id

AUDIENCE = "adss-model-gateway"
SCHEMA = """CREATE TABLE IF NOT EXISTS gw_calls(caller TEXT, at REAL);
CREATE TABLE IF NOT EXISTS gw_usage(day TEXT, caller TEXT, tokens INTEGER, PRIMARY KEY(day, caller));
CREATE TABLE IF NOT EXISTS gw_disabled(model TEXT PRIMARY KEY, reason TEXT);
CREATE TABLE IF NOT EXISTS gw_sessions(session TEXT PRIMARY KEY, agent TEXT, trust TEXT, at REAL);"""
TRUST = ("T0", "T1", "T2", "T3", "T4")
PASS = {"temperature", "top_p", "stop", "tools", "tool_choice", "response_format", "seed", "presence_penalty", "frequency_penalty", "reasoning_effort"}
MAX_BODY = 4_000_000


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


PINNED = re.compile(r"(?:19|20)\d\d-?[01]\d-?[0-3]\d|[-@]\d{3,4}(?:-v\d+(?::\d+)?)?$|@sha256:[0-9a-f]{64}$|@\d{8}$")
FLOATING = re.compile(r"(?:^|[/:\-])(?:latest|default|auto|preview|stable)$|\*")


def pinned(model_id: str) -> bool:
    """A model id names one snapshot when it carries a date, a numbered release (-002, @001) or a digest. "gpt-4o" and "llama3:8b" do not:
    the provider can point them at another model at any time (MDL-12)."""
    return not FLOATING.search(model_id) and bool(PINNED.search(model_id))


@dataclass
class Target:
    id: str                          # exact upstream model, never an alias such as "latest"
    base_url: str
    max_data_level: str = "L2"
    api_key: str = ""                # vault:// reference
    pinned_by: str = ""              # why an id without a date or number names one model, e.g. a self-hosted file with this hash


@dataclass
class Config:
    models: dict[str, list[Target]]  # alias -> targets in order of preference
    callers: dict[str, dict]
    resource_hosts: list[str] = field(default_factory=list)
    require_registered: bool = True
    timeout: float = 120
    norms: intent.Norms | None = None  # set: write one intent event per tool call
    norms_mode: str = "observe"        # observe: record only. enforce: withhold an answer with a call that a norm blocks
    policy: contentpolicy.Policy | None = None  # content policy for requests, tool results and answers; the checks below stay on

    @classmethod
    def load(cls, path: Path) -> "Config":
        raw = yaml.safe_load(Path(path).read_text("utf-8"))
        if unknown := set(raw) - {"models", "callers", "resource_hosts", "allow_hosts", "require_registered", "timeout", "norms", "norms_mode", "content_policy"}:
            raise ValueError(f"未知的网关字段：{unknown}")
        models = {a: [Target(**t) for t in ts] for a, ts in raw["models"].items()}
        for ts in models.values():
            for t in ts:
                if FLOATING.search(t.id) or not (pinned(t.id) or t.pinned_by.strip()):
                    raise ValueError(f"{t.id} 不是固定版本：用带日期或编号的版本，或者在 pinned_by 写明它为什么固定（MDL-12）")
                if t.max_data_level not in ("L1", "L2", "L3", "L4") or (t.api_key and not t.api_key.startswith("vault://")):
                    raise ValueError(f"{t.id}：max_data_level 无效，或 api_key 不是 vault:// 引用")
        if raw.get("norms_mode", "observe") not in ("observe", "enforce") or "norms_mode" in raw and not raw.get("norms"):
            raise ValueError("norms_mode 必须是 observe 或 enforce，并且需要 norms")
        for name, c in raw["callers"].items():
            if bad := set(c) - {"models", "rpm", "daily_tokens", "user_rpm", "user_daily_tokens", "max_output", "max_data_level", "images", "injection",
                                 "min_trust", "pseudonymize"}:
                raise ValueError(f"{name}：未知字段 {bad}")
            if c.get("min_trust", "T1") not in TRUST:
                raise ValueError(f"{name}：min_trust 必须是 T0–T4")
        return cls(models, raw["callers"], guard.resource_hosts(raw, "allow_hosts"), raw.get("require_registered", True), raw.get("timeout", 120),
                   intent.Norms.load(Path(path).parent / raw["norms"]) if raw.get("norms") else None,
                   raw.get("norms_mode", "observe"),
                   contentpolicy.Policy.load(Path(path).parent / raw["content_policy"]) if raw.get("content_policy") else None)


def disable_model(model: str, reason: str) -> None:
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO gw_disabled VALUES(?,?)", (model, reason))
    emit("model_disabled", "modelgw", model=model, reason=reason)


def enable_model(model: str) -> None:
    with db(SCHEMA) as c:
        c.execute("DELETE FROM gw_disabled WHERE model=?", (model,))
    emit("model_enabled", "modelgw", model=model)


def _limits(who: dict[str, tuple[int, int]], estimate: int) -> None:
    """who: name -> (requests a minute, tokens a day). Book before the call, so parallel requests cannot pass the limit together."""
    if estimate < 1:
        raise Refused(400, "用量估算无效")
    now, day = time.time(), date.today().isoformat()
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
        c.executemany("UPDATE gw_usage SET tokens=max(0, tokens+?) WHERE day=? AND caller=?", [(actual - estimate, date.today().isoformat(), n) for n in who])


_MAX_DEPTH = 32
_MAX_STRINGS = 20_000


def _walk(x, fn, depth: int = 0, counter: list | None = None):
    """Apply fn to every string of a JSON value, keys included. Anything else than JSON is refused (default deny)."""
    counter = counter if counter is not None else [0]
    if depth > _MAX_DEPTH:
        raise Refused(400, "请求嵌套过深，无法检查")
    if isinstance(x, str):
        counter[0] += 1
        if counter[0] > _MAX_STRINGS:
            raise Refused(400, "请求中的字段过多，无法检查")
        return fn(x)
    if isinstance(x, bool) or x is None or isinstance(x, (int, float)):
        return x
    if isinstance(x, list):
        return [_walk(v, fn, depth + 1, counter) for v in x]
    if isinstance(x, dict):
        out = {}
        for k, v in x.items():
            if not isinstance(k, str):
                raise Refused(400, "字段名无效")
            if fn(k) != k:  # a field name is not redacted in place: the request is refused
                raise Refused(400, "字段名中含有敏感数据或注入内容")
            out[k] = _walk(v, fn, depth + 1, counter)
        return out
    raise Refused(400, "请求含有无法检查的值")


def _values(x) -> list[tuple[str, str]]:
    """(field name, string value) of a JSON value in order. A string in a list takes the name of the field that holds the list."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, object]] = [("", x)]
    while stack:
        key, v = stack.pop()
        if isinstance(v, str):
            out.append((key, v))
        elif isinstance(v, list):
            stack.extend((key, i) for i in reversed(v))
        elif isinstance(v, dict):
            stack.extend((str(k), i) for k, i in reversed(list(v.items())))
    return out


def _strings(x) -> list[str]:
    out: list[str] = []
    _walk(x, lambda t: out.append(t) or t)
    return out


def _texts(content) -> list[str]:
    """The text of a message content: the string, or its text parts in order."""
    if isinstance(content, str):
        return [content]
    return [p["text"] for p in content or [] if isinstance(p, dict) and p.get("type") == "text" and isinstance(p.get("text"), str)]


LABELS = {"cn_mobile": "手机", "email": "邮箱", "cn_id_card": "身份证", "bank_card": "银行卡"}
_PLACEHOLDER = re.compile(r"\[(?:%s)_\d+\]" % "|".join(LABELS.values()))


class Pseudonyms:
    """Reversible replacement for one request (USE-09). The model sees [手机_1]; the answer gets the real value back.
    The table lives in memory for this request only: it is not logged and not sent. Secrets are never put back."""

    def __init__(self):
        self.fwd: dict[str, str] = {}
        self.back: dict[str, str] = {}

    def replace(self, text: str) -> str:
        for name, _level, pattern, check in guard.PII:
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


def _inspect(messages: list, caller: dict, extra: dict | None = None,
             pseudo: Pseudonyms | None = None) -> tuple[list, dict, str, str, list[dict]]:
    """Return (redacted messages, redacted pass-through fields, level before, level after, hits).

    Every string that reaches the model is checked: message text, text parts, names, tool call ids and arguments,
    and the pass-through fields (tools, response_format, stop). Text split over parts or messages is joined and checked again.
    With `pseudo`, personal data is replaced by placeholders, not removed.
    """
    out, before, after, hits = [], "L1", "L1", []

    def one(text: str, role: str) -> str:
        nonlocal before, after
        if pseudo is not None:
            before = max(before, dlp.classify(text).level)
            text = pseudo.replace(text)
        r = dlp.classify(text)
        before, after = max(before, r.level), max(after, r.clean_level)
        hits.extend(r.hits)
        # Tool results and retrieved content are data. An instruction in them has no good reason.
        g = guard.check(r.clean, "input")
        inj = [h for h in g.hits if h["type"] == "injection"]
        hits.extend({k: h[k] for k in ("type", "name")} | {"role": role} for h in inj)
        if g.action == "block" and (role == "tool" or caller.get("injection") == "block"):
            if role != "tool":
                raise Refused(400, "检测到提示注入")
            return g.text
        return r.clean

    def joined(parts: list[str], role: str, injection: bool = True) -> str | None:
        """Check text that was split. Returns the block text when the joined text is an injection in data, else None."""
        nonlocal before, after
        for glue in ("", " "):
            text = glue.join(parts)
            if guard.redact_sensitive(text)[1]:  # a secret that only appears when the pieces are joined cannot be redacted piece by piece
                raise Refused(400, "分片之间含有敏感数据，无法逐片脱敏")
            r = dlp.classify(text)
            before, after = max(before, r.level), max(after, r.clean_level)
            if not injection:
                continue
            g = guard.check(text, "input")
            if g.action == "block":
                hits.extend({"type": "injection", "name": h["name"], "role": role, "split": True} for h in g.hits if h["type"] == "injection")
                if role == "tool":
                    return g.text
                if caller.get("injection") == "block":
                    raise Refused(400, "检测到拆分的提示注入")
        return None

    for m in messages:
        if not isinstance(m, dict) or m.get("role") not in ("system", "developer", "user", "assistant", "tool"):
            raise Refused(400, "消息格式无效")
        role = m["role"]
        m = {k: m[k] for k in ("role", "content", "tool_calls", "tool_call_id", "name") if k in m}
        c = m.get("content")
        if isinstance(c, str):
            m["content"] = one(c, role)
        elif isinstance(c, list):
            parts = []
            for p in c:
                if not isinstance(p, dict):
                    raise Refused(400, "消息格式无效")
                if p.get("type") == "text":
                    if not isinstance(p.get("text"), str):
                        raise Refused(400, "消息格式无效")
                    parts.append({"type": "text", "text": one(p["text"], role)})
                elif caller.get("images"):
                    parts.append(_walk(p, lambda t: one(t, role)))
                else:
                    raise Refused(400, "图片和文件无法检查，这个调用方没有获准发送")
            texts = [p["text"] for p in parts if p.get("type") == "text"]
            if len(texts) > 1 and (blocked := joined(texts, role)):
                parts = [{"type": "text", "text": blocked}]
            m["content"] = parts
        elif c is not None:
            raise Refused(400, "消息格式无效")
        for k in ("name", "tool_call_id"):
            if k in m:
                if not isinstance(m[k], str):
                    raise Refused(400, "消息格式无效")
                m[k] = one(m[k], role)
        if m.get("tool_calls"):
            if not isinstance(m["tool_calls"], list):
                raise Refused(400, "消息格式无效")
            m["tool_calls"] = _walk(m["tool_calls"], lambda t: one(t, "assistant"))
        out.append(m)
    sent = _walk(extra or {}, lambda t: one(t, "tools"))
    fields = _values(sent)
    extra_texts = [v for _, v in fields]
    if len(extra_texts) > 1:  # tool descriptions and other fields: a secret or an instruction split over them
        joined(extra_texts, "tools")
    by_name: dict[str, list[str]] = {}
    for k, v in fields:
        by_name.setdefault(k, []).append(v)
    for same in by_name.values():  # the same field of several tools, with other fields in between
        if 1 < len(same) < len(extra_texts):
            joined(same, "tools")
    # Across messages: a secret or an instruction split over several messages, or over messages and tool descriptions.
    texts = [t for m in out for t in _texts(m.get("content"))]
    if len(texts) + len(extra_texts) > 1:
        joined(texts + extra_texts, "request", injection=False)
    own = [t for m in out if m["role"] != "tool" for t in _texts(m.get("content"))]
    if len(own) > 1 and caller.get("injection") == "block":
        joined(own, "user")  # refuses an instruction split over the caller's own messages
    tool_texts = [t for m in out if m["role"] == "tool" for t in _texts(m.get("content"))]
    if len(tool_texts) > 1 and (blocked := joined(tool_texts, "tool")):
        out = [m | {"content": blocked} if m["role"] == "tool" else m for m in out]
    return out, sent, before, after, hits


def _guard_output(x, allow: list[str], hits: list[dict]):
    """Check every string of the answer that reaches the caller: content, content parts and tool call arguments."""
    def one(text: str) -> str:
        g = guard.check(text, "output", allow)
        hits.extend(g.hits)
        return g.text
    return _walk(x, one)


NOTICE = contentpolicy.BLOCKED + "]"


class _Content:
    """The content policy on one request. It keeps the findings of each stage for the log."""

    def __init__(self, policy: contentpolicy.Policy, who: contentpolicy.Who):
        self.policy, self.who = policy, who
        self.found: dict[str, dict[tuple, dict]] = {}

    def check(self, text: str, stage: str, **kw) -> contentpolicy.Decision:
        d = contentpolicy.evaluate(self.policy, text, stage, self.who, **kw)
        seen = self.found.setdefault(stage, {})
        for f in d.findings:
            old = seen.setdefault((f["detector"], f["rule"], f["via"]), f | {"count": 0})
            old["count"] += f["count"]
        return d

    def _split(self, texts: list[str], pieces: list[contentpolicy.Decision], stage: str, **kw) -> str:
        """Text cut into several parts: "" or the notice, when the joined text holds more than its parts and that is not allowed."""
        if len(texts) < 2:
            return ""
        d = contentpolicy.evaluate(self.policy, "".join(texts), stage, self.who, use=("rules",), only=("category", "system_prompt"), **kw)
        count = lambda ds, name: sum(f["count"] for x in ds for f in x.findings if f["detector"] == name)
        new = [f | {"split": True} for f in d.findings if count([d], f["detector"]) > count(pieces, f["detector"])]
        for f in new:
            self.found.setdefault(stage, {})[(f["detector"], f["rule"], f["via"], "split")] = f
        # It cannot be removed part by part, so `redact` blocks here.
        return NOTICE if any(f["action"] in ("redact", "block") for f in new) else ""

    def one(self, text: str, stage: str, use: tuple = ("rules",)) -> contentpolicy.Decision:
        d = self.check(text, stage, use=use)
        if d.action == "block" and stage != "tool":
            raise Refused(403, d.text.strip("[]"))
        return d

    def request(self, messages: list, use: tuple) -> list:
        """The messages with the policy applied. A blocked tool result is replaced, as an injection is: the conversation can go on."""
        out, run = [], []  # run: neighbouring texts of one stage, (message, part or None, text, decision)

        def flush(stage: str) -> None:
            if notice := self._split([t for *_, t, _ in run], [d for *_, d in run], stage):
                if stage != "tool":
                    raise Refused(403, notice.strip("[]"))
                for m, part, *_ in run:
                    (m if part is None else part)["content" if part is None else "text"] = notice
            run.clear()

        last = ""
        for m in messages:
            if not isinstance(m, dict):  # _inspect refuses it
                out.append(m)
                continue
            m = dict(m)
            stage = {"system": "system", "developer": "system", "tool": "tool"}.get(m.get("role"), "input")
            if stage != last:
                flush(last)
            last = stage
            if isinstance(m.get("content"), str):
                d = self.one(m["content"], stage, use)
                run.append((m, None, m["content"], d))
                m["content"] = d.text
            elif isinstance(m.get("content"), list):
                m["content"] = [dict(p) if isinstance(p, dict) else p for p in m["content"]]
                for p in m["content"]:
                    if isinstance(p, dict) and isinstance(p.get("text"), str):
                        d = self.one(p["text"], stage, use)
                        run.append((m, p, p["text"], d))
                        p["text"] = d.text
            if isinstance(m.get("tool_calls"), list):
                m["tool_calls"] = [_call(t, lambda x: self.one(x, "input", use).text) for t in m["tool_calls"]]
            out.append(m)
        flush(last)
        return out

    def answer(self, msg: dict, messages: list) -> tuple[dict, bool]:
        """(the answer of the model, False) or (a notice in its place, True)."""
        text_of = lambda *roles: [t for m in messages if m["role"] in roles for t in _texts(m.get("content"))]
        leak = self.policy.leak("\n".join(text_of("system", "developer")), text_of("user", "tool"))
        decisions = []

        def one(text: str) -> str:
            decisions.append(self.check(text, "output", system_prompt=leak))
            return decisions[-1].text

        def fixed(text: str) -> str:
            """A name or an id cannot be shortened: a change here withholds the answer."""
            if one(text) != text and decisions[-1].action != "block":
                decisions[-1].action, decisions[-1].text = "block", NOTICE
            return text
        out = {k: v for k, v in msg.items() if k != "tool_calls"}
        if "content" in out:
            out["content"] = _walk(out["content"], one)
        if isinstance(msg.get("tool_calls"), list):
            out["tool_calls"] = [_call(t, one, fixed) for t in msg["tool_calls"]]
        blocked = next((d.text for d in decisions if d.action == "block"), "") or self._split(_said(msg), decisions, "output", system_prompt=leak)
        return ({"role": "assistant", "content": blocked}, True) if blocked else (out, False)

    def record(self, **fields) -> list[str]:
        for stage, found in self.found.items():
            contentpolicy.record(list(found.values()), stage, self.who, **fields)
        return sorted({f"{stage}:{f['detector']}:{f['action']}" for stage, found in self.found.items() for f in found.values()})


def _said(msg: dict) -> list[str]:
    """Every value of the answer in order, without the field names, so that text cut over several fields reads as one."""
    out = [v for _, v in _values(msg.get("content"))]
    for key, v in _values(msg.get("tool_calls")):
        if key == "arguments":
            try:
                out += [x for _, x in _values(json.loads(v))]
                continue
            except (ValueError, RecursionError):
                pass
        out.append(v)
    return out


def _call(call, value, other=None):
    """Apply `value` to the arguments of a tool call, inside the JSON so that it stays valid, and `other` to every other string."""
    if not isinstance(call, dict):
        return _walk(call, other or value)
    out = {}
    for k, v in call.items():
        if k == "function" and isinstance(v, dict):
            v = _call(v, value, other)
        elif k == "arguments" and isinstance(v, str):
            try:
                args = json.loads(v)
            except (ValueError, RecursionError):
                args = None
            if isinstance(args, (dict, list)):
                new = _walk(args, value)
                v = json.dumps(new, ensure_ascii=False) if new != args else v
            else:
                v = value(v)
        else:
            v = _walk(v, other or value)
        out[k] = v
    return out


def _session_trust(agent: str, session: str, seen: str) -> str:
    """The trust level of a session only gets worse. The caller reports it (X-ADSS-Trust) and can lie downwards, so the gateway keeps
    the worst level it has seen for the session, the caller's configured floor, and T4 once it has found an injection."""
    if not session:
        return seen
    with db(SCHEMA) as c:
        r = c.execute("SELECT agent, trust FROM gw_sessions WHERE session=?", (session,)).fetchone()
        if r and r["agent"] != agent:
            raise Refused(403, "会话编号属于另一个调用方")
        worst = max(seen, r["trust"] if r else "T0")
        c.execute("INSERT OR REPLACE INTO gw_sessions VALUES(?,?,?,?)", (session, agent, worst, time.time()))
    return worst


def handle(cfg: Config, token: str, body: dict, trust: str = "T1", session: str = "", translate=None) -> tuple[dict, str]:
    """One chat completion. Returns (OpenAI response, upstream model). `translate` turns another protocol's request into this one,
    after the caller is known, so a refused request of any protocol is in the log."""
    import httpx2

    from .gate import State
    start, rid = time.time(), new_id("MC")
    claimed = trust if trust in TRUST else "T4"
    log = {"id": rid, "session": session, "trust": claimed, "trust_claimed": trust if trust in TRUST else "invalid", "agent": "", "user": "",
           "model": "", "data_level": "L1"}
    content: _Content | None = None
    withheld = False
    try:
        try:
            claims = identity.check(token, AUDIENCE, "model:invoke")
        except (identity.IdentityError, ValueError) as e:
            raise Refused(401, str(e)) from e
        agent = claims["act"]["sub"]
        person = identity.for_person(claims)  # an agent that works on its own can hand work to another: then sub is an agent as well
        log |= {"agent": agent, "user": claims["sub"]}
        if reason := State().killed(agent):
            raise Refused(403, f"Kill Switch 已启用：{reason}")
        if translate is not None:
            log["protocol"] = "anthropic"
            body, log["dropped"] = translate(body)
        caller = cfg.callers.get(agent)
        alias = body.get("model")
        if caller is None or alias not in caller.get("models", []) or alias not in cfg.models:
            raise Refused(403, f"没有获准使用模型 {alias}")
        if not isinstance(body.get("messages"), list) or not body["messages"]:
            raise Refused(400, "需要 messages")
        pseudo = Pseudonyms() if caller.get("pseudonymize") else None
        given, extra = body["messages"], {k: v for k, v in body.items() if k in PASS}
        if cfg.policy:  # on the original text: _inspect would already have removed the secrets a rule can block
            try:
                content = _Content(cfg.policy, cfg.policy.who(claims["sub"] if person else "", agent, alias))
            except ValueError as e:  # deactivated since the token was checked
                raise Refused(403, str(e)) from e
            given = content.request(given, ("rules",))
            extra = _walk(extra, lambda t: content.one(t, "system").text)  # tool definitions: written by the application, like the system prompt
        messages, extra, before, after, hits = _inspect(given, caller, extra, pseudo)
        log["trust"] = _session_trust(agent, session, max(claimed, caller.get("min_trust", "T1"),
                                                         "T4" if any(h["type"] == "injection" for h in hits) else "T0"))
        log |= {"data_level": before, "sent_level": after, "hits": sorted({f"{h['type']}:{h['name']}" for h in hits})}
        if after > caller.get("max_data_level", "L3"):
            raise Refused(403, f"内容为 {after}，超过这个调用方的上限")
        with db(SCHEMA) as c:
            off = {r[0] for r in c.execute("SELECT model FROM gw_disabled")}
        usable = [t for t in cfg.models[alias] if t.id not in off and (not cfg.require_registered or assets.approved(t.id, "model"))]
        targets = [t for t in usable if t.max_data_level >= after]
        if not targets:
            raise Refused(403 if usable else 503, f"没有获准处理 {after} 数据的模型" if usable else "没有可用的已批准模型")
        asked = body.get("max_tokens", body.get("max_completion_tokens"))
        asked = 1024 if asked is None else asked
        if isinstance(asked, bool) or not isinstance(asked, int) or asked < 1:
            raise Refused(400, "max_tokens 必须是正整数")  # a negative value would lower the booked usage
        limit = min(asked, int(caller.get("max_output", 4096)))
        estimate = max(1, len(json.dumps(messages, ensure_ascii=False)) // 2 + limit)
        who = {agent: (caller.get("rpm", 30), caller.get("daily_tokens", 200_000))}
        if person:  # a browser can hold this token, so one user must not spend the budget of the application (IAM-17)
            who[f"{agent}|{claims['sub']}"] = (caller.get("user_rpm", 10), caller.get("user_daily_tokens", who[agent][1]))
        _limits(who, estimate)
        used, data, errors = 0, None, []
        try:
            if content:  # the classifier costs money: only after the limits, and it sees the redacted text
                messages = content.request(messages, ("classifier",))
            sent = extra | {"messages": messages, "max_tokens": limit}
            for t in targets:
                log |= {"model": t.id, "key": t.api_key.removeprefix("vault://")}
                try:
                    headers = {"Authorization": f"Bearer {secretstore.resolve(t.api_key, 'adss-model-gateway')}"} if t.api_key else {}
                    r = httpx2.post(f"{t.base_url.rstrip('/')}/chat/completions", json=sent | {"model": t.id}, headers=headers, timeout=cfg.timeout)
                    if r.status_code == 200:
                        data = r.json()
                        msg = data["choices"][0]["message"]
                        break
                    errors.append(str(r.status_code))
                    if r.status_code in (400, 413, 422):  # the request is at fault; another model will not help
                        break
                except (httpx2.HTTPError, ValueError, KeyError, IndexError, secretstore.SecretError) as e:
                    data = None
                    errors.append(type(e).__name__)
            if data is None:
                raise Refused(502, f"上游模型失败：{'、'.join(errors)}")
            usage = data.get("usage") or {}
            total = usage.get("total_tokens") if isinstance(usage, dict) else None
            used = total if isinstance(total, int) and not isinstance(total, bool) and total > 0 else estimate  # never book less than nothing
        finally:
            _settle(who, estimate, used)
        out_hits: list[dict] = []
        if not isinstance(msg, dict):
            raise Refused(502, "上游模型返回的格式无效")
        finish = data["choices"][0].get("finish_reason")
        if content:
            msg, withheld = content.answer({k: msg[k] for k in ("role", "content", "tool_calls") if k in msg}, messages)
            finish = "content_filter" if withheld else finish
        msg = {k: _guard_output(msg[k], cfg.resource_hosts, out_hits) for k in ("role", "content", "tool_calls") if k in msg}
        if pseudo is not None:  # after the output check: the person's own data coming back is not a leak
            if isinstance(msg.get("content"), str):
                msg["content"] = pseudo.restore(msg["content"])
            for t in msg.get("tool_calls") or []:
                f = t.get("function") if isinstance(t, dict) else None
                if isinstance(f, dict) and isinstance(f.get("arguments"), str):
                    f["arguments"] = pseudo.restore(f["arguments"])
            log["pseudonyms"] = len(pseudo.back)
        log |= {"tokens_in": usage.get("prompt_tokens", 0), "tokens_out": usage.get("completion_tokens", 0), "fallbacks": errors,
                "output_hits": sorted({f"{h['type']}:{h['name']}" for h in out_hits}), "decision": "withheld" if withheld else "allow"}
        clean = {"id": rid, "object": "chat.completion", "created": int(start), "model": alias, "usage": usage,
                 "choices": [{"index": 0, "finish_reason": finish,
                              "message": {k: v for k, v in msg.items() if k in ("role", "content", "tool_calls")}}]}
        if cfg.norms:
            from . import session as sessions
            try:  # the original messages: the client sends the same ones again, not the redacted copy
                seen = sessions.record(cfg.norms, claims["sub"], agent, session, body["messages"], msg, log["trust"], before, enforce=cfg.norms_mode == "enforce")
            except Exception as e:  # recording must not take an answer away from the user; the gap itself is visible
                emit("intent_error", "modelgw", id=rid, session=session, user=claims["sub"], agent=agent, error=type(e).__name__)
                seen = intent.check_calls(cfg.norms, msg.get("tool_calls"))  # the rules need no database, so a broken one does not open the gate
            if cfg.norms_mode == "enforce" and any(x["verdict"] == "block" for x in seen):
                log["decision"] = "withheld"
                clean["choices"] = [{"index": 0, "finish_reason": "stop", "message": intent.refusal(seen)}]
        return clean, log["model"]
    except Refused as e:
        log |= {"decision": "deny", "reason": str(e), "status": e.status}
        raise
    finally:
        if content:
            log["policy_hits"] = content.record(id=rid, session=session)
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


def app(cfg: Config, port: int | None = None):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    error = lambda status, text: JSONResponse({"error": {"message": f"ADSS：{text}", "type": "adss_policy"}}, status)
    a_error = lambda status, text: JSONResponse({"type": "error", "error": {"type": ERROR_TYPES.get(status, "api_error"), "message": f"ADSS：{text}"}}, status)

    from .guard import local_hosts
    hosts = local_hosts(port)
    bad_host = lambda request: hosts is not None and request.headers.get("host") not in hosts

    async def read(request):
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

    async def messages(request):
        if bad_host(request):
            return a_error(421, "Host 无效")
        try:
            data = await read(request)
            out, _ = await run_in_threadpool(handle, cfg, anthropic_token(request.headers), data, request.headers.get("x-adss-trust", "T1"),
                                             request.headers.get("x-adss-session", "")[:64], from_anthropic)
            m = to_anthropic(out)
        except Refused as e:
            return a_error(e.status, str(e))
        except (ValueError, TypeError, KeyError, AttributeError):
            return a_error(400, "请求格式无效")
        if data.get("stream"):
            return Response(anthropic_events(m), media_type="text/event-stream")
        return JSONResponse(m)

    async def count_tokens(request):
        """An estimate, the same one the limits use. Nothing is sent upstream."""
        if bad_host(request):
            return a_error(421, "Host 无效")
        try:
            data = await read(request)
            identity.check(anthropic_token(request.headers), AUDIENCE, "model:invoke")
        except Refused as e:
            return a_error(e.status, str(e))
        except (identity.IdentityError, ValueError) as e:
            return a_error(401, str(e))
        try:
            body, _ = from_anthropic(data | {"max_tokens": 1})
        except Refused as e:
            return a_error(e.status, str(e))
        except (TypeError, KeyError, AttributeError):
            return a_error(400, "请求格式无效")
        return JSONResponse({"input_tokens": len(json.dumps(body["messages"] + body.get("tools", []), ensure_ascii=False)) // 2})

    async def chat(request):
        if bad_host(request):
            return error(421, "Host 无效")
        try:
            data = await read(request)
        except Refused as e:
            return error(e.status, str(e))
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        try:
            out, _ = await run_in_threadpool(handle, cfg, token, data, request.headers.get("x-adss-trust", "T1"),
                                             request.headers.get("x-adss-session", "")[:64])
        except Refused as e:
            return error(e.status, str(e))
        except (ValueError, TypeError, KeyError, AttributeError):
            return error(400, "请求格式无效")
        if data.get("stream"):
            # The output check needs the whole text, so the answer arrives in one chunk.
            ch = out["choices"][0]
            delta = dict(ch["message"])
            if delta.get("tool_calls"):
                delta["tool_calls"] = [{"index": i, **t} for i, t in enumerate(delta["tool_calls"])]
            base = {k: out[k] for k in ("id", "created", "model")} | {"object": "chat.completion.chunk"}
            events = [base | {"choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                      base | {"choices": [{"index": 0, "delta": {}, "finish_reason": ch["finish_reason"]}], "usage": out["usage"]}]
            return Response("".join(f"data: {json.dumps(e, ensure_ascii=False)}\n\n" for e in events) + "data: [DONE]\n\n", media_type="text/event-stream")
        return JSONResponse(out)

    async def models(request):
        if hosts is not None and request.headers.get("host") not in hosts:
            return error(421, "Host 无效")
        try:
            c = identity.check(request.headers.get("authorization", "").removeprefix("Bearer ").strip(), AUDIENCE, "model:invoke")
        except ValueError as e:
            return error(401, str(e))
        return JSONResponse({"object": "list", "data": [{"id": m, "object": "model"} for m in cfg.callers.get(c["act"]["sub"], {}).get("models", [])]})

    return Starlette(routes=[Route("/v1/chat/completions", chat, methods=["POST"]), Route("/v1/messages", messages, methods=["POST"]),
                             Route("/v1/messages/count_tokens", count_tokens, methods=["POST"]), Route("/v1/models", models)])


def register(sub) -> None:
    p = sub.add_parser("modelgw", help="K06 模型网关")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("serve")
    x.add_argument("config", type=Path)
    x.add_argument("--port", type=int, default=8791)
    x = s.add_parser("disable")
    x.add_argument("model")
    x.add_argument("--reason", required=True)
    s.add_parser("enable").add_argument("model")

    def run(a) -> int:
        if a.action == "serve":
            import sys

            import uvicorn
            cfg = Config.load(a.config)
            for problem in cfg.policy.problems(cfg.callers, cfg.models) if cfg.policy else ():
                print(f"内容策略：{problem}", file=sys.stderr)
            uvicorn.run(app(cfg, a.port), host="127.0.0.1", port=a.port, log_level="warning")
        elif a.action == "disable":
            disable_model(a.model, a.reason)
        else:
            enable_model(a.model)
        return 0
    p.set_defaults(fn=run)
