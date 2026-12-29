"""K06 records of another AI gateway, turned into sessions. LiteLLM is the sample; clients need no change.

The answer of LiteLLM has one shape for every interface, but the request keeps the shape of its own interface, so each is parsed here.
Checked against the output of LiteLLM 1.113.0 for /v1/chat/completions, /v1/messages and /v1/responses.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from inspection_runtime.state_store import emit, now_iso, timestamp
from security_policies import answer_form, generated_code_inspection, tool_call_intent
from . import conversation_sessions

SESSION_HEADERS = ("x-claude-code-session-id", "x-session-id", "session_id", "session-id")
_ROUTES = [("messages", re.compile(r"/messages$")), ("responses", re.compile(r"/responses(?:/compact)?$")), ("chat", re.compile(r"/chat/completions$"))]
_TYPES = {"acompletion": "chat", "completion": "chat", "anthropic_messages": "messages", "aresponses": "responses", "responses": "responses"}
MAX_BODY = 20_000_000


class Unreadable(ValueError):
    """The record cannot be used. The message says why and holds no content."""


@dataclass
class Turn:
    user: str
    agent: str
    given: str
    messages: list
    answer: dict
    at: float
    rid: str = ""
    prev: str = ""
    extra: dict = field(default_factory=dict)


def _join(content) -> str:
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    return "".join(p if isinstance(p, str) else p.get("text") for p in content if isinstance(p, str) or isinstance(p, dict) and isinstance(p.get("text"), str))


def _call(cid, name, args) -> dict:
    return {"id": str(cid or ""), "type": "function", "function": {"name": str(name or ""), "arguments": args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)}}


def _merge(out: list[dict], text: str, calls: list[dict]) -> None:
    """One answer can arrive as several items. It is one assistant message, in the answer and when the client sends it back."""
    if out and out[-1]["role"] == "assistant":
        out[-1]["content"] += text
        out[-1].setdefault("tool_calls", []).extend(calls)
    else:
        out.append({"role": "assistant", "content": text, "tool_calls": list(calls)})


def from_messages(messages) -> list[dict]:
    """Anthropic /v1/messages: tool results are blocks of a user message."""
    out: list[dict] = []
    for m in messages if isinstance(messages, list) else []:
        if not isinstance(m, dict) or m.get("role") not in ("user", "assistant"):
            continue
        blocks = [b for b in m["content"] if isinstance(b, dict)] if isinstance(m.get("content"), list) else [{"type": "text", "text": _join(m.get("content"))}]
        text = "".join(b["text"] for b in blocks if b.get("type") == "text" and isinstance(b.get("text"), str))
        if m["role"] == "assistant":
            _merge(out, text, [_call(b.get("id"), b.get("name"), b.get("input")) for b in blocks if b.get("type") == "tool_use"])
            continue
        for b in blocks:
            if b.get("type") == "tool_result":
                out.append({"role": "tool", "tool_call_id": str(b.get("tool_use_id") or ""), "content": _join(b.get("content"))} |
                           ({"is_error": b["is_error"]} if isinstance(b.get("is_error"), bool) else {}))
        if text:
            out.append({"role": "user", "content": text})
    return out


def from_responses(items) -> list[dict]:
    """OpenAI /v1/responses: messages, calls and outputs are items of one list."""
    if isinstance(items, str):
        return [{"role": "user", "content": items}]
    out: list[dict] = []
    for i in items if isinstance(items, list) else []:
        if not isinstance(i, dict):
            continue
        kind = i.get("type") or "message"
        if kind == "message" and i.get("role") == "assistant":
            _merge(out, _join(i.get("content")), [])
        elif kind == "message" and i.get("role") == "user":
            out.append({"role": "user", "content": _join(i.get("content"))})
        elif kind == "function_call":
            _merge(out, "", [_call(i.get("call_id"), i.get("name"), i.get("arguments"))])
        elif kind == "custom_tool_call":
            _merge(out, "", [_call(i.get("call_id"), i.get("name"), {"input": i.get("input")})])
        elif kind == "local_shell_call":
            _merge(out, "", [_call(i.get("call_id"), "shell", i.get("action") or {})])
        elif kind == "shell_call":
            a = i.get("action") if isinstance(i.get("action"), dict) else {}
            _merge(out, "", [_call(i.get("call_id"), "shell", {"command": "\n".join(c for c in a.get("commands") or [] if isinstance(c, str))})])
        elif kind == "apply_patch_call":
            o = i.get("operation") if isinstance(i.get("operation"), dict) else {}
            _merge(out, "", [_call(i.get("call_id"), "apply_patch", {"file_path": o.get("path"), "content": "\n".join(x[1:] for x in str(o.get("diff") or "").splitlines() if x.startswith("+"))})])
        elif kind in ("function_call_output", "custom_tool_call_output", "local_shell_call_output", "shell_call_output", "apply_patch_call_output"):
            o = i.get("output")
            out.append({"role": "tool", "tool_call_id": str(i.get("call_id") or ""), "content": _join(o) if isinstance(o, (str, list)) else json.dumps(o, ensure_ascii=False)})
    return out


def _answer(r) -> dict:
    """The answer of any of the three interfaces. LiteLLM writes that of /v1/messages in the shape of a chat completion."""
    if not isinstance(r, dict):
        raise Unreadable("没有回答，或正文已被网关移除")
    if isinstance(r.get("choices"), list) and r["choices"] and isinstance(r["choices"][0], dict) and isinstance(r["choices"][0].get("message"), dict):
        m = r["choices"][0]["message"]
        return {"role": "assistant", "content": _join(m.get("content")), "tool_calls": m["tool_calls"] if m.get("tool_calls") and not m.get("function_call") else answer_form.tool_calls(answer_form.read(m))}
    out = from_responses(r["output"]) if isinstance(r.get("output"), list) else \
        from_messages([{"role": "assistant", "content": r["content"]}]) if isinstance(r.get("content"), list) else None
    if out is None:
        raise Unreadable("回答的格式无法识别")
    return out[-1] if out else {"role": "assistant", "content": ""}


def _when(v) -> float:
    try:
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else timestamp(v)
    except (TypeError, ValueError):
        return time.time()


def parse(rec: dict) -> Turn | None:
    """One record: a StandardLoggingPayload of LiteLLM, or {route, user, agent, headers, request, response, time} of another gateway.

    None: not a conversation, for example an embedding. The user is the one the gateway authenticated. `end_user` is written by the client, so it is not used.
    """
    if not isinstance(rec, dict):
        raise Unreadable("不是 JSON 对象")
    if "request" in rec:
        kind = next((k for k, r in _ROUTES if r.search(str(rec.get("route") or "").split("?")[0])), None)
        req, answer, user, agent = rec["request"], rec.get("response"), rec.get("user"), rec.get("agent")
        if not isinstance(req, dict):
            raise Unreadable("request 不是对象")
        body, prev, headers, at = req.get("input") if kind == "responses" else req.get("messages"), req.get("previous_response_id"), rec.get("headers"), rec.get("time")
        given = ""
    else:
        meta, more = rec.get("metadata") or {}, rec.get("adss") or {}
        if not isinstance(meta, dict) or not isinstance(more, dict):
            raise Unreadable("metadata 无效")
        kind = _TYPES.get(str(rec.get("call_type")))
        if kind and rec.get("status") not in ("success", None):
            return None
        body, answer, at = rec.get("messages"), rec.get("response"), rec.get("startTime")
        user = meta.get("user_api_key_user_id") or (f"key:{str(meta['user_api_key_hash'])[:12]}" if meta.get("user_api_key_hash") else "")
        agent, headers, prev = meta.get("user_api_key_alias"), meta.get("requester_custom_headers"), more.get("previous_response_id")
        given = more.get("session") or rec.get("session_id") or ""
    if kind is None:
        return None
    if not user:
        raise Unreadable("没有网关认证的用户")
    if not isinstance(body, (list, str)) or isinstance(body, str) and kind != "responses":
        raise Unreadable("没有消息，或正文已被网关移除")
    low = {str(k).lower(): v for k, v in headers.items()} if isinstance(headers, dict) else {}
    given = next((str(low[h]) for h in SESSION_HEADERS if low.get(h)), str(given))
    msgs = body if kind == "chat" else from_messages(body) if kind == "messages" else from_responses(body)
    more = rec["adss"] if isinstance(rec.get("adss"), dict) else {}
    rid = str(more.get("response_id") or (answer.get("id") if isinstance(answer, dict) else "") or rec.get("id") or "")
    return Turn(str(user), conversation_sessions.key_name(str(agent)) if agent else "gateway", given[:200], msgs, _answer(answer), _when(at), rid, str(prev or "") if kind == "responses" else "",
                {"blocked": more.get("blocked") is True, "judged": "blocked" in more, "shown": more["shown"] if isinstance(more.get("shown"), str) else ""})


def _code(rec, mode: str, subject: str = "", agent: str = "") -> list[dict]:
    """Malicious code and payment addresses in this answer. Returns the hits for which it must not go out."""
    try:
        hits = generated_code_inspection.inspect_answer(rec["response"])
    except (KeyError, TypeError, AttributeError, IndexError) as e:  # nobody looked at it, and the log says so
        hits = [{"type": "unchecked", "name": type(e).__name__, "title": "回答的格式无法识别，没有检查", "where": "other"}]
    return hits if generated_code_inspection.report(hits, "gwlog", mode, subject=subject, agent=agent) else []


def _network(address) -> str:
    try:
        ip = ipaddress.ip_address(str(address or "").split(",")[0].strip())
    except ValueError:
        return ""
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False))


def _skills(answer: dict) -> list[str]:
    """Claude Code loads a Skill with a tool call of that name. Only the name is kept."""
    out = set()
    for t in answer.get("tool_calls") or []:
        f = t.get("function") if isinstance(t, dict) and isinstance(t.get("function"), dict) else {}
        try:
            args = json.loads(f.get("arguments") or "{}") if f.get("name") == "Skill" else {}
        except (ValueError, TypeError):
            continue
        if isinstance(args, dict) and (name := args.get("skill") or args.get("command")):
            out.add(tool_call_intent.clean(str(name), 64))
    return sorted(out)


def _use(rec: dict, skills: list[str]) -> bool:
    """Who used how much, from which network, with which Skill: what the rules for stolen keys need, and nothing of the talk. False: the record does not say."""
    u = rec.get("usage") if isinstance(rec.get("usage"), dict) else rec
    meta = u.get("metadata") if isinstance(u.get("metadata"), dict) else {}
    user, alias = meta.get("user_api_key_user_id"), meta.get("user_api_key_alias")
    count = lambda k: v if isinstance(v := u.get(k), int) and not isinstance(v, bool) and v > 0 else 0
    key = str(meta.get("user_api_key_hash") or "")[:12]
    network = _network(u.get("requester_ip_address") or meta.get("requester_ip_address"))
    if not (user or key) or not (count("prompt_tokens") or count("completion_tokens") or network or skills):
        return False
    emit("gateway_use", "gwlog", subject=conversation_sessions.pseudonym(str(user or f"key:{key}")), agent=conversation_sessions.key_name(str(alias or key)),
         model=tool_call_intent.clean(str(u.get("model") or ""), 100), tokens_in=count("prompt_tokens"), tokens_out=count("completion_tokens"), network=network, skills=skills,
         called_at=now_iso(_when(u.get("startTime"))))
    return True


def take(norms: tool_call_intent.Norms, recs: list[dict]) -> Counter:
    """Store records in the order in which they happened. One bad record does not stop the others; the counts say what was left out."""
    n, turns = Counter(), []
    for r in recs:
        if isinstance(r, dict) and set(r) == {"usage"}:  # the plug-in in enforce mode sends the turn apart
            n["用量" if _use(r, []) else "无法使用：用量记录不完整"] += 1
            continue
        if let_through(norms, r):
            n["未经判断放行"] += 1
            _code(r, "observe")
            continue
        try:
            t = parse(r)
        except Unreadable as e:
            n[f"无法使用：{e}"] += 1
        except (KeyError, TypeError, AttributeError, IndexError) as e:
            n[f"无法使用：格式错误 {type(e).__name__}"] += 1
        else:
            if t is None:
                n["不是对话"] += 1
            else:
                turns.append((t, r))
    for t, r in sorted(turns, key=lambda x: x[0].at):
        got = conversation_sessions.record(norms, t.user, t.agent, t.given, t.messages, t.answer, prev=t.prev, rid=t.rid, at=t.at, component="gwlog",
                             enforce=t.extra["blocked"], ahead=t.extra["shown"])
        n["重复" if got is None else "已处理"] += 1
        if got is not None:
            _use(r, _skills(t.answer))
        if got is not None and not t.extra["judged"]:
            _code(r, "observe", conversation_sessions.pseudonym(t.user), t.agent)
    if len(recs) > 1 or any(k.startswith("无法使用") for k in n):  # one good record at a time is the normal case and needs no line
        emit("gateway_import", "gwlog", counts=dict(n))
    return n


def decide(norms: tool_call_intent.Norms, rec: dict, code_mode: str = "observe") -> dict:
    """Judge one answer before the client gets it, and store the turn. `adss.shown` is the text that is with the client already."""
    more = rec["adss"] if isinstance(rec, dict) and isinstance(rec.get("adss"), dict) else {}
    shown = more["shown"] if isinstance(more.get("shown"), str) else ""
    try:
        t = parse(rec)
        if t is None:
            raise Unreadable("不是对话")
    except (Unreadable, KeyError, TypeError, AttributeError, IndexError):
        # The client wrote the request. One that cannot be read must not be a way around the rules: the answer is judged alone.
        found = tool_call_intent.check_calls(norms, _answer(rec.get("response") if isinstance(rec, dict) else None).get("tool_calls"))
        return _verdict(found, shown, _code(rec, code_mode))
    code = _code(rec, code_mode, conversation_sessions.pseudonym(t.user), t.agent)
    if code:
        t.answer = generated_code_inspection.refusal(code, shown)  # this is what the client gets and sends back
    try:
        found = conversation_sessions.record(norms, t.user, t.agent, t.given, t.messages, t.answer, prev=t.prev, rid=t.rid, at=t.at, component="gwlog", enforce=True, ahead=shown)
    except Exception as e:  # the rules need no database: a broken one does not open the gate
        emit("intent_error", "gwlog", subject=conversation_sessions.pseudonym(t.user), agent=t.agent, error=type(e).__name__)
        found = None
    if found is None:
        found = tool_call_intent.check_calls(norms, t.answer.get("tool_calls"))
    return _verdict(found, shown, code)


def _verdict(found: list[dict], shown: str, code: list[dict]) -> dict:
    if code:
        return {"verdict": "block", "message": generated_code_inspection.refusal(code, shown)["content"][len(shown) if shown.strip() else 0:]}
    if not any(e["verdict"] == "block" for e in found):
        return {"verdict": "allow"}
    return {"verdict": "block", "message": tool_call_intent.refusal(found, shown)["content"][len(shown) if shown.strip() else 0:]}


def let_through(norms: tool_call_intent.Norms, rec: dict) -> bool:
    """A record that the gateway sent on without a verdict. The verdict may still have been made, only too late."""
    if not isinstance(rec, dict) or not isinstance(rec.get("adss"), dict) or not rec["adss"].get("let_through"):
        return False
    try:
        t = parse(rec)
    except (Unreadable, KeyError, TypeError, AttributeError, IndexError):
        return False  # take() counts it
    if t is None:
        return False
    emit("gate_open", "gwlog", subject=conversation_sessions.pseudonym(t.user), agent=t.agent, verdicts=sorted({e["verdict"] for e in tool_call_intent.check_calls(norms, t.answer.get("tool_calls"))}))
    if conversation_sessions.record(norms, t.user, t.agent, t.given, t.messages, t.answer, prev=t.prev, rid=t.rid, at=t.at, component="gwlog") is not None:
        return True
    return conversation_sessions.release(t.user, t.agent, t.given, t.messages, t.answer, t.prev, t.rid, "gwlog")  # stored before, by the verdict that came too late


def load(path: Path, norms: tool_call_intent.Norms) -> Counter:
    """JSON lines. A line can be the payload itself or a list of payloads."""
    recs, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                v = json.loads(line)
            except ValueError:
                bad += 1
                continue
            recs += v if isinstance(v, list) else [v]
    n = take(norms, recs)
    if bad:
        n["无法使用：不是 JSON"] += bad
    return n


def app(norms: tool_call_intent.Norms, token: str, port: int | None = None, code_mode: str = "observe"):
    """POST /v1/ingest stores records; POST /v1/decide also says whether an answer may go to the client. A raw record lives in memory only while it is parsed."""
    import hmac

    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from security_policies.content_inspection import local_hosts
    if not isinstance(token, str) or len(token) < 16:
        raise ValueError("接入服务需要至少 16 个字符的令牌")
    hosts = local_hosts(port)

    async def body_of(request):
        """(value, None) or (None, the refusal)."""
        if hosts is not None and request.headers.get("host") not in hosts:
            return None, JSONResponse({"error": "Host 无效"}, 421)
        if not hmac.compare_digest(request.headers.get("authorization", "").removeprefix("Bearer ").strip().encode(), token.encode()):
            return None, JSONResponse({"error": "需要令牌"}, 401)
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                return None, JSONResponse({"error": "内容过大"}, 413)
        try:
            return json.loads(bytes(body)), None
        except ValueError:
            return None, JSONResponse({"error": "不是有效的 JSON"}, 400)

    async def ingest(request):
        v, no = await body_of(request)
        return no or JSONResponse({"counts": dict(await run_in_threadpool(take, norms, v if isinstance(v, list) else [v]))})

    async def judge(request):
        v, no = await body_of(request)
        if no:
            return no
        try:
            return JSONResponse(await run_in_threadpool(decide, norms, v, code_mode))
        except (Unreadable, KeyError, TypeError, AttributeError, IndexError) as e:  # no verdict: the gateway does what its setting for failures says
            return JSONResponse({"error": str(e) if isinstance(e, Unreadable) else "格式错误"}, 422)

    return Starlette(routes=[Route("/v1/ingest", ingest, methods=["POST"]), Route("/v1/decide", judge, methods=["POST"])])
