"""K08 gateway guardrails: the checks of this package, in the guardrail formats that other AI gateways already speak.

LiteLLM (Generic Guardrail API), agentgateway (webhook), Portkey (webhook) and Higress (the qwen3guard plugin) each call one URL here.
A gateway cannot be trusted to apply a rewritten answer: LiteLLM, agentgateway and Portkey all send the original text on when the answer
is a stream. So a finding in an answer stops the whole answer. Requests are never streams, there the finding is replaced.
What goes wrong inside this service is also a "no" in the format of the gateway: an HTTP error would let the content pass on some of them.
"""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from conversation_records.gateway_log_import import from_messages
from inspection_runtime.state_store import emit
from security_policies import generated_code_inspection, tool_call_intent
from security_policies.content_inspection import check, local_hosts
from security_policies.redaction import PII, redact_sensitive
from security_policies.text_security import normalise

from .content_guard import service_token

MAX_BODY = 20_000_000  # bytes. LiteLLM sends the images of a conversation too
MAX_TEXT = 1_500_000  # characters in one call. The checks need 2 to 4 seconds for each million
MAX_QUICK = 300_000  # characters. Higress waits 2 seconds and then lets the content pass, so a text that takes longer is refused
MAX_PIECES = 50_000  # different texts in one whole request. Each costs a check, however short it is: 100,000 need 2.6 seconds
MAX_USER_ID = 1_000  # characters. Claude Code sends about 200. A longer one gets no exception for its random IDs, so the work for it stays small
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


# ---------- LiteLLM, the whole body of a request: POST /litellm/request-body ----------
# LiteLLM shows a guardrail only a part of a request and sends the provider all of it, also fields that it does not know: with an Anthropic model, `system` on /v1/chat/completions.
# So whoever has the body asks here before LiteLLM works with it (deploy/services/litellm-gateway/config/company_login_auth.py). One rule, and no list of what LiteLLM shows:
# every text is checked wherever it stands, and what is not text, or has a name that is not below, is refused. A field that LiteLLM or a provider adds later is refused too.

_BOTH = {"model", "messages", "max_tokens", "stream", "temperature", "top_p", "tools", "tool_choice"}
_FIELDS = {
    "/v1/messages": _BOTH | {"system", "metadata", "stop_sequences", "top_k", "thinking", "output_config", "context_management", "service_tier"},
    "/v1/chat/completions": _BOTH | {"max_completion_tokens", "stop", "stream_options", "parallel_tool_calls", "response_format", "reasoning_effort", "user", "n", "seed", "frequency_penalty",
                                     "presence_penalty"},
}
_ROLES = {"system", "developer", "user", "assistant", "tool"}
# The names inside a field. Not here: image, document, file, redacted_thinking, tools that the provider runs, and everything that names an address to fetch
_KEYS = set("""role content type text name id cache_control ttl scope input tool_use_id is_error caller thinking signature thinking_blocks reasoning_content tool_name tool definition
    tool_calls tool_call_id function arguments index description input_schema input_examples parameters strict defer_loading eager_input_streaming disable_parallel_tool_use
    budget_tokens display user_id effort format schema json_schema include_usage edits keep value trigger clear_at_least clear_tool_inputs exclude_tools""".split())
_KINDS = set("""text tool_use tool_result thinking tool_reference tool_addition tool_removal tool_definition custom function ephemeral direct adaptive enabled disabled auto any none tool
    json_schema json_object clear_thinking_20251015 clear_tool_uses_20250919 thinking_turns tool_uses input_tokens""".split())
_DATA = {"input", "input_schema", "input_examples", "parameters", "schema"}  # written by the caller in any form, so only the texts in it count


def _named(x) -> str:
    """A field name for the refusal. The caller wrote it, so it can also be a secret."""
    return x if isinstance(x, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,39}", x) else "（名称不能显示）"


def _known(x) -> None:
    for v in x if isinstance(x, list) else ():
        _known(v)
    if not isinstance(x, dict):
        return
    kind = x.get("type", "text")
    if not isinstance(kind, str) or kind not in _KINDS:
        raise No(f"ADSS：网关不能检查 {_named(kind)} 类型的内容，所以没有发出。只接受文字和客户端自己运行的工具")
    for k, v in x.items():
        if v is not None and k not in _KEYS:
            raise No(f"ADSS：网关不能检查字段 {_named(k)}，所以没有发出")
        if k not in _DATA:
            _known(v)


def _everything(x) -> list[str]:
    """All strings, names and long numbers: each of them reaches the provider. Escapes in a string that holds JSON must not hide a text."""
    if isinstance(x, dict):
        return [s for k, v in x.items() for s in (k, *_everything(v))]
    if isinstance(x, list):
        return [s for v in x for s in _everything(v)]
    if isinstance(x, str):
        try:
            inner = json.loads(x) if x.lstrip()[:1] in ("{", "[", '"') else None
        except ValueError:
            inner = None
        return [x, *(_everything(inner) if inner != x else ())]
    return [str(x)] if isinstance(x, (int, float)) and abs(x) >= 1e6 else []


def _where(x, text: str) -> str | None:
    """The field with this text, for the refusal. What stands below _DATA is named by the caller and can be a secret, so the path ends there."""
    for k, v in x.items() if isinstance(x, dict) else ((None, v) for v in x) if isinstance(x, list) else ():
        if k in _DATA or not isinstance(v, (dict, list)):
            inner = "" if text in _everything(v) else None
        else:
            inner = _where(v, text)
        if inner is not None:
            return ".".join(filter(None, (k, inner)))
    return None


_MACHINE_ID = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-f]{64}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?![0-9A-Za-z])")


def _only_id_digits(text: str, level: str) -> bool:
    """Is the bank card in this text nothing but digits of such an ID? Every other pattern sees the text as it is, and a card beside an ID or an ID of digits alone still counts."""
    masked = _MACHINE_ID.sub(lambda m: re.sub(r"\d", "a", m[0]) if re.search("[a-f]", m[0]) else m[0], text)
    return not any(redact_sensitive(v, level)[1] for v in (masked, normalise(masked))) and not any(
        redact_sensitive(v, "L5")[1] or any(ok is None or ok(m[0]) for name, at, p, ok in PII if name != "bank_card" and at >= level for m in p.finditer(v))
        for v in (text, normalise(text)))  # L5: secrets only


def _excused(body: dict, headers: list, level: str) -> set[str]:
    """Claude Code sends a random device ID and UUIDs in metadata.user_id. For 1 person in 2,000 the digits look like a bank card, and that person was refused at every request.
    These are the texts of that field where only this is wrong. A text that also stands in another field is not among them."""
    meta = body.get("metadata")
    user_id = meta.get("user_id") if isinstance(meta, dict) else None
    if not isinstance(user_id, str) or len(user_id) > MAX_USER_ID:
        return set()
    others = _everything(body | {"metadata": {k: v for k, v in meta.items() if k != "user_id"}}) + [h[1] for h in headers]
    return {t for t in set(_everything(user_id)).difference(others) if _only_id_digits(t, level)}


def _taken(blocks, *kinds: str) -> list[str]:
    """Take the texts out that LiteLLM shows to the guardrail later. It can put a clean text in their place, and nothing else can."""
    out = []
    for b in blocks if isinstance(blocks, list) else ():
        if b.get("type") == "text" and isinstance(b.get("text"), str):
            out.append(b.pop("text"))
        elif b.get("type") in kinds and isinstance(b.get("content"), str):
            out.append(b.pop("content"))
        elif b.get("type") in kinds:
            out += _taken(b.get("content"))
    return out


def litellm_body(rules: Rules, b: dict) -> tuple[dict, list[str]]:
    path, body, headers = b.get("path"), b.get("body"), b.get("headers")
    if not isinstance(path, str) or path not in _FIELDS or not isinstance(body, dict) or not isinstance(headers, list):
        raise Unreadable("需要 path、headers 和 body")
    if more := [k for k in body if k not in _FIELDS[path]]:
        raise No(f"ADSS：网关不能检查字段 {_named(more[0])}，所以没有发出")
    if not isinstance(body.get("model"), str) or not re.fullmatch(r"[\w.:/\[\]-]{1,128}", body["model"], re.A):  # a comma would ask several models
        raise No("ADSS：model 无效")
    messages = body.get("messages")
    if not isinstance(messages, list) or not all(isinstance(m, dict) and isinstance(m.get("role"), str) and m["role"] in _ROLES for m in messages):
        raise No("ADSS：messages 中有无法识别的消息")
    for blocks in (body.get("system"), *(m.get("content") for m in messages)):
        if blocks is not None and not isinstance(blocks, str) and not (isinstance(blocks, list) and all(isinstance(x, dict) for x in blocks)):
            raise No("ADSS：content 必须是文字，或者内容块的列表")
    _known(list(body.values()))
    # The headers that LiteLLM sends on
    for h in headers:
        if not isinstance(h, list) or len(h) != 2 or not all(isinstance(x, str) for x in h) or not h[0].startswith("anthropic-") or not re.fullmatch(r"[\w.,:; /-]{0,1000}", h[1], re.A):
            raise No("ADSS：anthropic-* 请求头无效")
    shown = _taken(body.get("system"))
    if isinstance(body.get("system"), str):
        shown.append(body.pop("system"))
    for m in messages:
        inner = ("tool_result",) if path == "/v1/messages" and m["role"] != "system" else ()
        shown += [m.pop("content")] if isinstance(m.get("content"), str) else _taken(m.get("content"), *inner)
    rest, shown = list(dict.fromkeys(_everything(body) + [h[1] for h in headers])), list(dict.fromkeys(shown))
    if len(rest) + len(shown) > MAX_PIECES:
        raise No(f"ADSS：请求中不同的文字太多（超过 {MAX_PIECES} 段），无法检查，所以没有发出")
    new, names = of_request(rules, rest)
    # After the check, not before it: the size limit comes first, and the check sees every text as it was sent
    changed = [a for a, b in zip(rest, new) if a != b]
    if changed and (excused := _excused(body, headers, rules.min_level).intersection(changed)):
        changed = [t for t in changed if t not in excused]
        for h in (h for t in excused for h in check(t, "input", min_level=rules.min_level).hits if h["name"] == "bank_card"):
            names.remove(h["name"])
    if changed:
        field = _where(body, changed[0])
        raise No(f"ADSS：消息文字以外的位置有敏感数据（{_hits(names)}），例如{f'字段 {field}' if field else '请求头或字段名称'}。这里不能替换，所以没有发出")
    # Checked again although LiteLLM shows them: if a later version stops doing it, an instruction is still found. It replaces the secrets.
    for t in _flat(shown):
        names += of_request(rules, [t])[1]
    return {"action": "NONE"}, names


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
    "/litellm/request-body": Hook("litellm", litellm_body, lambda why: {"action": "BLOCKED", "blocked_reason": why}),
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
