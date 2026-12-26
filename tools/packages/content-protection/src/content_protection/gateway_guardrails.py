"""K08 gateway guardrails: the checks of this package, in the guardrail formats that other AI gateways already speak.

LiteLLM (Generic Guardrail API), agentgateway (webhook), Portkey (webhook) and Higress (the qwen3guard plugin) each call one URL here.
A gateway cannot be trusted to apply a rewritten answer: LiteLLM, agentgateway and Portkey all send the original text on when the answer
is a stream. So a finding in an answer stops the whole answer. Requests are never streams, there the finding is replaced.
What goes wrong inside this service is also a "no" in the format of the gateway: an HTTP error would let the content pass on some of them.
"""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from conversation_records.gateway_log_import import from_messages
from inspection_runtime.state_store import emit
from security_policies import generated_code_inspection, tool_call_intent
from security_policies.content_inspection import check, local_hosts
from security_policies.redaction import redact_sensitive
from security_policies.text_security import normalise

from .content_guard import service_token

MAX_BODY = 20_000_000  # bytes. LiteLLM sends the images of a conversation too
MAX_TEXT = 1_500_000  # characters in one call. The checks need 2 to 4 seconds for each million
MAX_QUICK = 300_000  # characters. Higress waits 2 seconds and then lets the content pass, so a text that takes longer is refused
MAX_PARALLEL = 8
WAIT = 1.0  # seconds that a call waits for a free place


class Unreadable(ValueError):
    """The body does not have the format of this gateway. The message holds no content."""


class No(Exception):
    """The content must not pass. The message is shown to the client."""


@dataclass
class Rules:
    norms: tool_call_intent.Norms
    allow_hosts: list[str] = field(default_factory=list)
    keep_resources: bool = False
    min_level: str = "L4"
    injection: str = "block"  # block | report
    generated_code: str = "observe"  # malicious code or an unregistered payment address in an answer: write it down, or withhold the answer


# ---------- the two questions ----------

def _hits(names) -> str:
    return "、".join(sorted(set(names)))


def _flat(texts) -> list[str]:
    if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
        raise Unreadable("文字必须是字符串的列表")
    if sum(map(len, texts)) > MAX_TEXT:
        raise No("ADSS：内容过大，无法检查")
    return texts


def of_request(rules: Rules, texts: list[str]) -> tuple[list[str], list[str]]:
    """(the texts with secrets replaced, names of what was found). Raises No when an instruction is hidden in them."""
    out, names, texts = [], [], _flat(texts)
    joined = [" ".join(texts)] if len(texts) > 1 else []  # an instruction can be split over the parts of one tool result
    for n, t in enumerate(texts + joined):
        r = check(t, "input", min_level=rules.min_level)
        if r.action == "block":
            if rules.injection == "block":
                raise No(f"ADSS：请求中有提示注入（{_hits(h['name'] for h in r.hits if h['type'] == 'injection')}）")
            clean, more = redact_sensitive(t, rules.min_level)  # check() returned a notice in place of the text
            r.text, r.hits = clean, [h for h in r.hits if h["type"] == "injection"] + more
        if n < len(texts):
            out.append(r.text)
        names += [h["name"] for h in r.hits if n < len(texts) or h["type"] == "injection"]
    return out, names


def _calls(raw) -> list[dict]:
    """Tool calls in the form that tool_call_intent reads. One that cannot be read is refused: nobody else would look at it."""
    out = []
    for c in raw if isinstance(raw, list) else [raw] if raw else []:
        f = c.get("function") if isinstance(c, dict) else None
        if f is None and isinstance(c, dict) and isinstance(c.get("custom"), dict):
            f = {"name": c["custom"].get("name"), "arguments": c["custom"].get("input")}
        if not isinstance(f, dict) or not isinstance(f.get("arguments"), (str, dict, type(None))):
            raise No("ADSS：回答中有无法识别的工具调用")
        if isinstance(f.get("arguments"), str) and f["arguments"].lstrip().startswith("*** Begin Patch"):  # the raw text of a custom tool
            f = f | {"arguments": {"input": f["arguments"]}}
        out.append({"function": f})
    return out


def _strings(x) -> list[str]:
    if isinstance(x, str):
        return [x]
    return [s for v in (x.values() if isinstance(x, dict) else x if isinstance(x, list) else ()) for s in _strings(v)]


def _arguments(call: dict) -> list[str]:
    a = call["function"].get("arguments")
    try:
        return _strings(json.loads(a) if isinstance(a, str) else a)  # decoded: \u0041 must not hide a key
    except ValueError:
        return _strings(a)


def of_answer(rules: Rules, texts: list[str], calls, whole=None) -> list[str]:
    """Names of norms that only warn. Raises No when the answer must not reach the client. `whole` is the answer in the form of the provider, when the gateway sends it."""
    calls, names, texts = _calls(calls), [], _flat(texts)
    args = _flat([s for c in calls for s in _arguments(c)])
    for t in texts + (["".join(texts)] if len(texts) > 1 else []):
        names += [h["name"] for h in check(t, "output", rules.allow_hosts, min_level=rules.min_level).hits
                  if not (rules.keep_resources and h["type"] == "external_resource")]
    for s in args:  # nobody renders arguments, so only secrets and personal data count there
        names += [h["name"] for v in dict.fromkeys((s, normalise(s))) for h in redact_sensitive(v, rules.min_level)[1]]
    if names:
        raise No(f"ADSS：回答中有不能发出的内容（{_hits(names)}），整条回答没有发出")
    code = generated_code_inspection.inspect_answer(whole or {"content": [{"type": "text", "text": t} for t in texts], "tool_calls": calls})
    if generated_code_inspection.report(code, "guard", rules.generated_code):
        raise No(generated_code_inspection.refusal(code)["content"])
    found = tool_call_intent.check_calls(rules.norms, calls)
    if any(e["verdict"] == "block" for e in found):
        raise No(tool_call_intent.refusal(found)["content"])
    return [e["norm"] for e in found if e["verdict"] == "warn"]


# ---------- LiteLLM: POST /beta/litellm_basic_guardrail_api ----------

# Tools of /v1/responses that the client runs, but whose calls LiteLLM does not send to a guardrail. Only the request can be refused.
# LiteLLM 1.115.1 names apply_patch and computer_* in the request. It leaves shell and local_shell out, so those two stay a gap there.
_UNSEEN_TOOLS = ("local_shell", "shell", "apply_patch", "computer")


def litellm(rules: Rules, b: dict) -> tuple[dict, list[str]]:
    texts = _flat(b.get("texts") or [])
    if b.get("input_type") == "response":
        return {"action": "NONE"}, of_answer(rules, texts, b.get("tool_calls"))
    if b.get("input_type") != "request":
        raise Unreadable("input_type 必须是 request 或 response")
    for t in b.get("tools") or []:
        kind = str(t.get("type") or "") if isinstance(t, dict) else ""
        if kind in _UNSEEN_TOOLS or kind.startswith("computer_use"):
            raise No(f"ADSS：网关不能检查工具 {kind} 的调用，请改用普通的函数工具")
    new, names = of_request(rules, texts)
    return ({"action": "GUARDRAIL_INTERVENED", "texts": new} if new != texts else {"action": "NONE"}), names


# ---------- agentgateway: POST /request and /response ----------

def _messages(items) -> list[dict]:
    if not isinstance(items, list) or not all(isinstance(m, dict) and isinstance(m.get("role"), str) and isinstance(m.get("content"), str) for m in items):
        raise Unreadable("消息必须有 role 和文字 content")
    return items


def _body(b: dict, key: str) -> list:
    v = b.get("body")
    if not isinstance(v, dict) or not isinstance(v.get(key), list):
        raise Unreadable(f"需要 body.{key}")
    return v[key]


def agentgateway_request(rules: Rules, b: dict) -> tuple[dict, list[str]]:
    msgs = _messages(_body(b, "messages"))
    old = [m["content"] for m in msgs]
    new, names = of_request(rules, old)
    if new == old:
        return {"action": {}}, names
    return {"action": {"body": {"messages": [{"role": m["role"], "content": t} for m, t in zip(msgs, new)]}, "reason": _hits(names)}}, names


def agentgateway_response(rules: Rules, b: dict) -> tuple[dict, list[str]]:
    """This gateway sends the text only. It has no field for tool calls, so nothing here can judge them."""
    msgs = _messages([c.get("message") if isinstance(c, dict) else None for c in _body(b, "choices")])
    return {"action": {}}, of_answer(rules, [m["content"] for m in msgs], None)


# ---------- Portkey: POST /portkey ----------

_TEXT_KEYS = {"content", "text", "input", "output", "prompt", "system", "instructions", "reasoning_content", "reasoning", "refusal", "thinking"}


def _rewrite(x, fn: Callable[[str], str], key: str = ""):
    """Apply fn to every string under a text key. Images, ids and names stay as they are."""
    if isinstance(x, str):
        return fn(x) if key in _TEXT_KEYS else x
    if isinstance(x, list):
        return [_rewrite(v, fn, key) for v in x]
    return {k: _rewrite(v, fn, k) for k, v in x.items()} if isinstance(x, dict) else x


def _texts(x) -> list[str]:
    out: list[str] = []
    _rewrite(x, lambda t: out.append(t) or t)
    return out


def _portkey_answer(j: dict) -> tuple[list[str], list]:
    """The texts and the tool calls of an answer to /v1/chat/completions, /v1/completions or /v1/messages. Portkey runs no hook for /v1/responses."""
    if isinstance(j.get("choices"), list):
        msgs = [c.get("message") or {"content": c.get("text")} if isinstance(c, dict) else None for c in j["choices"]]
        if not all(isinstance(m, dict) for m in msgs):
            raise Unreadable("回答的格式无法识别")
        calls = [c for m in msgs for c in m.get("tool_calls") or []] + [{"function": m["function_call"]} for m in msgs if m.get("function_call")]
        return _texts([{k: v for k, v in m.items() if k not in ("tool_calls", "function_call")} for m in msgs]), calls
    if isinstance(j.get("content"), list):
        blocks, out = j["content"], from_messages([{"role": "assistant", "content": j["content"]}])
        return _texts({"content": [b for b in blocks if not isinstance(b, dict) or b.get("type") != "tool_use"]}), [c for m in out for c in m.get("tool_calls") or []]
    raise Unreadable("回答的格式无法识别")


def portkey(rules: Rules, b: dict) -> tuple[dict, list[str]]:
    kind = "request" if b.get("eventType") == "beforeRequestHook" else "response" if b.get("eventType") == "afterRequestHook" else ""
    j = b[kind].get("json") if kind and isinstance(b.get(kind), dict) else None
    if not isinstance(j, dict):
        raise Unreadable("需要 eventType，以及对应的 request.json 或 response.json")
    if kind == "response":
        return {"verdict": True}, of_answer(rules, *_portkey_answer(j), whole=j)
    if b["request"].get("isStreamingRequest") or j.get("stream"):
        raise No("ADSS：Portkey 不能拦截流式回答，请把 stream 设为 false")
    old = _texts(j)
    new, names = of_request(rules, old)
    if new == old:
        return {"verdict": True}, names
    it = iter(new)
    return {"verdict": True, "transformedData": {"request": {"json": _rewrite(j, lambda _: next(it))}}}, names


# ---------- Higress, plugin qwen3guard: POST /v1/chat/completions ----------

def _label(safety: str, categories: str = "None") -> dict:
    """The answer of a Qwen3Guard model. The plugin reads the line `Safety:` of the first choice."""
    return {"id": "content-protection", "object": "chat.completion", "created": int(time.time()), "model": "content-protection",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": f"Safety: {safety}\nCategories: {categories}"}}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}


def qwen3guard(rules: Rules, b: dict) -> tuple[dict, list[str]]:
    """Judges the last message: a prompt when its role is user, an answer when it is assistant. The format cannot carry a rewritten text."""
    if b.get("stream"):
        raise Unreadable("不支持 stream")
    m = _messages((b.get("messages") or [None])[-1:] if isinstance(b.get("messages"), list) else None)[0]
    if len(m["content"]) > MAX_QUICK:
        raise No("ADSS：内容过大，无法在网关的等待时间内检查")
    if m["role"] == "assistant":
        return _label("Safe"), of_answer(rules, [m["content"]], None)
    new, names = of_request(rules, [m["content"]])
    if new != [m["content"]]:
        raise No(f"ADSS：请求中有敏感数据（{_hits(names)}）")
    return _label("Controversial", "Jailbreak") if names else _label("Safe"), names


# ---------- the service ----------

@dataclass(frozen=True)
class Hook:
    gateway: str
    judge: Callable[[Rules, dict], tuple[dict, list[str]]]
    no: Callable[[str], dict]
    fails_open: bool = False  # this gateway lets the content pass on an HTTP error, so even a wrong token is answered in its format


def _reject(reason: str) -> dict:
    text = json.dumps({"error": {"message": reason, "type": "guardrail_blocked", "code": "content_policy_violation"}}, ensure_ascii=False)
    return {"action": {"body": text, "status_code": 403, "reason": reason}}


HOOKS = {
    "/beta/litellm_basic_guardrail_api": Hook("litellm", litellm, lambda why: {"action": "BLOCKED", "blocked_reason": why}),
    "/request": Hook("agentgateway", agentgateway_request, _reject),
    "/response": Hook("agentgateway", agentgateway_response, _reject),
    "/portkey": Hook("portkey", portkey, lambda why: {"verdict": False, "data": {"reason": why}}, fails_open=True),
    "/v1/chat/completions": Hook("higress", qwen3guard, lambda why: _label("Unsafe", why), fails_open=True),
}


def answer(rules: Rules, hook: Hook, raw: bytes) -> dict:
    """One call of a gateway. Every way out of here is a verdict."""
    try:
        b = json.loads(raw)
        if not isinstance(b, dict):
            raise Unreadable("需要 JSON 对象")
        out, names = hook.judge(rules, b)
        verdict = "allow"
    except No as e:
        out, names, verdict = hook.no(str(e)), [str(e)], "block"
    except Unreadable as e:
        out, names, verdict = hook.no(f"ADSS 无法检查：{e}"), [str(e)], "error"
    except Exception as e:  # a bug in a check, or JSON that is broken or nested too deeply: closed, and seen in the log
        out, names, verdict = hook.no("ADSS 无法检查这段内容，所以没有放行"), [type(e).__name__], "error"
    if names or verdict != "allow":
        emit("gateway_guardrail", "guard", gateway=hook.gateway, verdict=verdict, found=sorted(set(names)))
    return out


def app(rules: Rules, token: str, port: int | None = None):
    """HTTP service for the gateways above. Same token and Host rules as `guard serve`; the token may also come as x-api-key (LiteLLM)."""
    import asyncio
    import hmac

    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    if not isinstance(token, str) or len(token) < 16:
        raise ValueError("护栏接口需要至少 16 个字符的令牌")
    hosts, slots = local_hosts(port), asyncio.Semaphore(MAX_PARALLEL)

    def stranger(request) -> tuple[int, str] | None:
        if hosts is not None and request.headers.get("host") not in hosts:
            return 421, "Host 无效"
        given = request.headers.get("authorization", "").removeprefix("Bearer ").strip() or request.headers.get("x-api-key", "")
        if not hmac.compare_digest(given.encode(), token.encode()):
            emit("guard_auth_failed", "guard", peer=str(request.client.host if request.client else "?"))
            return 401, "需要令牌"
        return None

    async def body_of(request) -> bytes | None:
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                return None
        return bytes(body)

    def route(hook: Hook):
        def closed(why: str):
            emit("gateway_guardrail", "guard", gateway=hook.gateway, verdict="error", found=[why])
            return JSONResponse(hook.no(f"ADSS 无法检查：{why}"))

        async def handle(request):
            if bad := stranger(request):
                return JSONResponse(hook.no(f"ADSS：{bad[1]}"), 200 if hook.fails_open else bad[0])
            try:
                await asyncio.wait_for(slots.acquire(), WAIT)
            except TimeoutError:
                return closed("繁忙，请稍后重试")
            try:
                raw = await asyncio.wait_for(body_of(request), 10)
                return closed("内容过大") if raw is None else JSONResponse(await run_in_threadpool(answer, rules, hook, raw))
            except TimeoutError:
                return closed("请求没有在 10 秒内发完")
            finally:
                slots.release()
        return handle

    async def health(request):
        bad = stranger(request)
        return JSONResponse({"error": bad[1]}, bad[0]) if bad else JSONResponse({"ok": True})

    return Starlette(routes=[*(Route(path, route(h), methods=["POST"]) for path, h in HOOKS.items()), Route("/healthz", health)])


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("serve", help="启动护栏服务，等 AI 网关来调用")
    x.add_argument("norms", type=Path, help="公司规范，用来判断工具调用，例如 examples/norms.yaml")
    x.add_argument("--port", type=int, default=8798)
    x.add_argument("--token-env", default="GATEWAY_GUARDRAILS_TOKEN", help="从这个环境变量读取令牌；没有时生成一个并显示一次")
    x.add_argument("--allow-host", action="append", help="回答中可以有这个域名的图片；*.example.com 表示全部子域名")
    x.add_argument("--keep-resources", action="store_true", help="不检查回答中的外部图片和 HTML。只在客户端不渲染它们的时候使用")
    x.add_argument("--min-level", choices=["L3", "L4"], default="L4", help="L4：密钥、身份证、银行卡；L3：还包括邮箱和手机号")
    x.add_argument("--injection", choices=["block", "report"], default="block", help="请求中有提示注入时：拦截，或只记录")
    x.add_argument("--generated-code", choices=generated_code_inspection.MODES, default="observe", help="工具调用中有恶意代码或没有登记的收款地址时：observe 只记录，enforce 拦截")

    def go(a) -> int:
        import uvicorn
        rules = Rules(tool_call_intent.Norms.load(a.norms), a.allow_host or [], a.keep_resources, a.min_level, a.injection, a.generated_code)
        uvicorn.run(app(rules, service_token(a.token_env), a.port), host="127.0.0.1", port=a.port, log_level="warning")
        return 0
    p.set_defaults(fn=go)
