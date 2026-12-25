"""K06 the LiteLLM plugin in examples/. LiteLLM itself is replaced by small stand-ins that have the event shapes seen in 1.113.0; the plugin talks to the real ADSS service."""
import asyncio
import importlib.util
import json
import sys
import types
from pathlib import Path

import httpx2 as httpx  # LiteLLM brings httpx; this project has httpx2, with the same interface
import pytest

from model_gateway import conversation_sessions, gateway_log_import
from security_policies import tool_call_intent

ROOT = Path(__file__).parents[1]
TOKEN = "t" * 20
BAD, GOOD = "vercel --prod", "git status"
KINDS = {"chat": "/v1/chat/completions", "messages": "/v1/messages", "responses": "/v1/responses"}


class Obj:
    """Stands in for the pydantic objects of LiteLLM."""
    def __init__(self, **k):
        self.__dict__.update({a: wrap(v) for a, v in k.items()})

    def model_dump(self, mode=None):
        return {k: plain(v) for k, v in self.__dict__.items()}


def wrap(v):
    return Obj(**v) if isinstance(v, dict) else [wrap(x) for x in v] if isinstance(v, list) else v


def plain(v):
    return v.model_dump() if isinstance(v, Obj) else [plain(x) for x in v] if isinstance(v, list) else v


@pytest.fixture
def plugin(monkeypatch):
    mods = {n: types.ModuleType(n) for n in ("litellm", "litellm.integrations", "litellm.integrations.custom_logger", "litellm.types", "litellm.types.llms", "litellm.types.llms.openai")}
    mods["litellm.integrations.custom_logger"].CustomLogger = type("CustomLogger", (), {})
    o = mods["litellm.types.llms.openai"]
    o.ResponsesAPIStreamEvents = types.SimpleNamespace(**{n: "response." + n.lower().replace("output_item_", "output_item.").replace("content_part_", "content_part.").replace("output_text_", "output_text.")
                                                          for n in ("OUTPUT_ITEM_ADDED", "CONTENT_PART_ADDED", "OUTPUT_TEXT_DELTA", "OUTPUT_TEXT_DONE", "CONTENT_PART_DONE", "OUTPUT_ITEM_DONE")})
    for n in ("OutputItemAddedEvent", "ContentPartAddedEvent", "OutputTextDeltaEvent", "OutputTextDoneEvent", "ContentPartDoneEvent", "OutputItemDoneEvent"):
        setattr(o, n, Obj)
    mods["litellm.types.llms"].openai = o
    mods["httpx"] = httpx
    for n, m in mods.items():
        monkeypatch.setitem(sys.modules, n, m)
    monkeypatch.setenv("ADSS_INGEST_TOKEN", TOKEN)
    monkeypatch.setenv("ADSS_MODE", "enforce")
    spec = importlib.util.spec_from_file_location("litellm_adss_test", ROOT / "examples/litellm_tool_call_check.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.norms = tool_call_intent.Norms.load(ROOT / "examples/norms.yaml")

    def connect(handler=None):
        t = m.Tap()
        t.client = httpx.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"}, transport=httpx.MockTransport(handler) if handler else httpx.ASGITransport(gateway_log_import.app(m.norms, TOKEN)))
        return t
    m.connect = connect
    return m


def answer(kind, cmds, text="先看看"):
    args = [json.dumps({"command": c}) for c in cmds]
    if kind == "chat":
        calls = [{"id": f"c{i}", "type": "function", "function": {"name": "Bash", "arguments": a}} for i, a in enumerate(args)]
        return Obj(id="r1", choices=[{"index": 0, "finish_reason": "tool_calls", "message": {"role": "assistant", "content": text, "tool_calls": calls or None, "function_call": None}}])
    if kind == "messages":
        return {"id": "r1", "content": [{"type": "text", "text": text}] + [{"type": "tool_use", "id": f"c{i}", "name": "Bash", "input": {"command": c}} for i, c in enumerate(cmds)], "stop_reason": "tool_use"}
    return Obj(id="r1", output=[{"type": "message", "id": "m", "role": "assistant", "content": [{"type": "output_text", "text": text}]}] + [{"type": "function_call", "id": f"f{i}", "call_id": f"c{i}", "name": "shell", "arguments": a} for i, a in enumerate(args)])


def chunks(kind, cmds):
    args = [json.dumps({"command": c}) for c in cmds]
    if kind == "chat":
        k = lambda d, f=None: Obj(id="r1", choices=[{"index": 0, "finish_reason": f, "delta": {"content": None, "tool_calls": None, "function_call": None} | d}])
        out = [k({"content": "先看"}), k({"content": "看"})]
        for i, a in enumerate(args):
            out += [k({"tool_calls": [{"index": i, "id": f"c{i}", "function": {"name": "Bash", "arguments": a[:12]}}]}), k({"tool_calls": [{"index": i, "id": None, "function": {"name": None, "arguments": a[12:]}}]})]
        return out + [k({}, "tool_calls"), Obj(id="r1", choices=[], usage={"total_tokens": 9})]
    if kind == "messages":
        e = lambda t, **f: f"event: {t}\ndata: {json.dumps({'type': t} | f)}\n\n".encode()
        out = [e("message_start", message={"id": "r1"}), e("content_block_start", index=0, content_block={"type": "text", "text": ""}), e("content_block_delta", index=0, delta={"type": "text_delta", "text": "先看看"}), e("content_block_stop", index=0)]
        for i, a in enumerate(args, 1):
            out += [e("content_block_start", index=i, content_block={"type": "tool_use", "id": f"c{i}", "name": "Bash", "input": {}}), *(e("content_block_delta", index=i, delta={"type": "input_json_delta", "partial_json": p}) for p in (a[:12], a[12:])), e("ping"), e("content_block_stop", index=i)]
        raw = b"".join(out + [e("message_delta", delta={"stop_reason": "tool_use"}, usage={"output_tokens": 7}), e("message_stop")])
        return [raw[i:i + 37] for i in range(0, len(raw), 37)]  # LiteLLM does not cut at the end of an event
    items = answer("responses", cmds).model_dump()["output"]
    out = [{"type": "response.created", "response": {"id": "r1", "output": []}}, {"type": "response.output_item.added", "output_index": 0, "item": items[0] | {"content": []}},
           {"type": "response.output_text.delta", "output_index": 0, "delta": "先看看"}]
    for i, x in enumerate(items[1:], 1):
        out += [{"type": "response.output_item.added", "output_index": i, "item": x | {"arguments": ""}}, {"type": "response.function_call_arguments.delta", "output_index": i, "delta": x["arguments"]}, {"type": "response.output_item.done", "output_index": i, "item": x}]
    out += [{"type": "response.output_text.done", "output_index": 0, "text": "先看看"}, {"type": "response.output_item.done", "output_index": 0, "item": items[0]}, {"type": "response.completed", "response": {"id": "r1", "output": items}}]
    return [Obj(**x | {"sequence_number": n}) for n, x in enumerate(out)]


WHO = {"user_id": "wang", "api_key": "h", "key_alias": "cc"}


def asked(kind, text="部署到 Vercel"):
    q = [{"role": "user", "content": text}]
    return {"proxy_server_request": {"headers": {"X-Session-Id": "s1"}, "body": {"input": q} if kind == "responses" else {"messages": q}}}


async def go(tap, kind, cmds, stream, data=None):
    """What reaches the client, as chunks."""
    who, data = types.SimpleNamespace(request_route=KINDS[kind], **WHO), data or asked(kind)
    if not stream:
        got = [await tap.async_post_call_success_hook(data, who, answer(kind, cmds))]
    else:
        async def up():
            for c in chunks(kind, cmds):
                yield c
        got = [c async for c in tap.async_post_call_streaming_iterator_hook(who, up(), data)]
    await asyncio.gather(*tap.tasks)
    return got


def text(got):
    return b"".join(g if isinstance(g, bytes) else json.dumps(plain(g) if isinstance(g, Obj) else g).encode() for g in got).decode().encode().decode("unicode_escape", "ignore") + b"".join(g for g in got if isinstance(g, bytes)).decode()


ALL = [(k, s) for k in KINDS for s in (False, True)]


@pytest.mark.parametrize("kind,stream", ALL)
def test_a_forbidden_call_does_not_reach_the_client(plugin, kind, stream):
    got = text(asyncio.run(go(plugin.connect(), kind, [GOOD, BAD], stream)))
    assert BAD not in got and GOOD not in got and "vercel --" not in got and "ADSS 没有执行这一步" in got
    assert '"type": "function_call"' not in got and "tool_use" not in got and "function_call_arguments" not in got and '"tool_calls"' not in got.replace('"tool_calls": null', "")
    acts = [e for e in conversation_sessions.timeline("wang", 1) if e["stage"] == "execute"]
    assert [(e["target"], e["result"]) for e in acts] == [("vercel.com", "blocked")]


@pytest.mark.parametrize("kind,stream", ALL)
def test_an_allowed_answer_is_not_changed(plugin, kind, stream):
    for cmds in ([GOOD], []):
        got = asyncio.run(go(plugin.connect(), kind, cmds, stream))
        want = chunks(kind, cmds) if stream else [answer(kind, cmds)]
        if stream and kind == "messages":
            ev = lambda v: sorted(b"".join(v).split(b"\n\n"))  # a ping may come earlier
            assert ev(got) == ev(want)
        else:
            assert [plain(g) for g in got] == [plain(w) for w in want]


@pytest.mark.parametrize("kind", KINDS)
def test_text_does_not_wait_for_the_end(plugin, kind):
    async def run():
        ended = []
        async def up():
            for c in chunks(kind, [GOOD]):
                yield c
            ended.append(1)
        who = types.SimpleNamespace(request_route=KINDS[kind], **WHO)
        early = [c async for c in plugin.connect().async_post_call_streaming_iterator_hook(who, up(), asked(kind)) if not ended]
        return text(early)
    early = asyncio.run(run())
    assert "先看" in early and "git" not in early


@pytest.mark.parametrize("kind,stream", ALL)
@pytest.mark.parametrize("fault", ["down", "slow", "error", "nonsense"])
def test_a_fault_lets_the_answer_through_or_not_as_set(plugin, monkeypatch, kind, stream, fault):
    async def handler(req):
        if fault == "down":
            raise httpx.ConnectError("x")
        if fault == "slow":
            await asyncio.sleep(0.3)
        return httpx.Response(500) if fault == "error" else httpx.Response(200, text="?")
    monkeypatch.setenv("ADSS_TIMEOUT", "0.05")
    tap = plugin.connect(handler)
    assert "vercel --" in text(asyncio.run(go(tap, kind, [BAD], stream)))
    assert any(r["adss"].get("let_through") for r, _ in tap.waiting)
    monkeypatch.setenv("ADSS_ON_FAILURE", "block")
    got = text(asyncio.run(go(plugin.connect(handler), kind, [BAD], stream)))
    assert "vercel --" not in got and "ADSS 暂时无法判断" in got
    assert "ADSS" not in text(asyncio.run(go(plugin.connect(handler), kind, [], stream)))


def test_what_was_let_through_is_recorded_later(plugin):
    real = httpx.ASGITransport(gateway_log_import.app(plugin.norms, TOKEN))
    up = []
    async def handler(req):
        if not up:
            raise httpx.ConnectError("x")
        return await real.handle_async_request(req)
    async def run():
        tap = plugin.connect(handler)
        await go(tap, "chat", [BAD], False)
        assert not conversation_sessions.timeline("wang", 1)
        up.append(1)
        tap._store({"route": "/v1/embeddings", "request": {}})
        await asyncio.gather(*tap.tasks)
        assert not tap.waiting and tap.waiting_bytes == 0
    asyncio.run(run())
    assert [e["result"] for e in conversation_sessions.timeline("wang", 1) if e["stage"] == "execute"] == ["pending"]


def test_a_verdict_that_came_too_late_is_corrected(plugin):
    """ADSS stored the call as blocked, but the client has it. The next turn must join the session and give the result."""
    real = httpx.ASGITransport(gateway_log_import.app(plugin.norms, TOKEN))
    async def handler(req):
        r = await real.handle_async_request(req)
        if req.url.path.endswith("decide"):
            await r.aread()
            raise httpx.ReadTimeout("x")
        return r
    async def run():
        tap, data = plugin.connect(handler), asked("chat")
        data["proxy_server_request"]["headers"] = {}  # joined by content alone
        await go(tap, "chat", [BAD], False, data)
        first = [e for e in conversation_sessions.timeline("wang", 1) if e["stage"] == "execute"]
        assert [e["result"] for e in first] == ["pending"]
        m = plain(answer("chat", [BAD]))["choices"][0]["message"]
        data["proxy_server_request"]["body"]["messages"] += [m, {"role": "tool", "tool_call_id": "c0", "content": "exit code: 0"}, {"role": "user", "content": "继续"}]
        await go(tap, "chat", [], False, data)
    asyncio.run(run())
    acts = conversation_sessions.timeline("wang", 1)
    assert [e["result"] for e in acts if e["stage"] == "execute"] == ["success"] and len({e["sess"] for e in acts}) == 1


@pytest.mark.parametrize("stream", [False, True])
def test_the_session_goes_on_after_a_block(plugin, stream):
    async def run():
        tap, data = plugin.connect(), asked("chat")
        data["proxy_server_request"]["headers"] = {}
        got = await go(tap, "chat", [BAD], stream, data)
        said = "".join((c.get("delta") or c.get("message"))["content"] or "" for g in got for c in plain(g)["choices"])
        data["proxy_server_request"]["body"]["messages"] += [{"role": "assistant", "content": said}, {"role": "user", "content": "换成 netlify"}]
        await go(tap, "chat", ["netlify deploy --prod"], stream, data)
    asyncio.run(run())
    acts = [e for e in conversation_sessions.timeline("wang", 1) if e["stage"] == "execute"]
    assert {(e["target"], e["result"]) for e in acts} == {("vercel.com", "blocked"), ("netlify.com", "blocked")} and len({e["sess"] for e in acts}) == 1


@pytest.mark.parametrize("change", ["large", "messages", "nothing"])
def test_the_request_cannot_be_used_to_get_around_the_verdict(plugin, change):
    seen = []
    real = httpx.ASGITransport(gateway_log_import.app(plugin.norms, TOKEN))
    async def handler(req):
        if req.url.path.endswith("decide"):
            seen.append(len(req.content))
        return await real.handle_async_request(req)
    data = asked("chat", "部署到 Vercel " + "x" * 3_000_000) if change == "large" else asked("chat")
    if change != "large":
        data["proxy_server_request"]["body"] = {"messages": {"a": 1}} if change == "messages" else {}
    assert "vercel --" not in text(asyncio.run(go(plugin.connect(handler), "chat", [BAD], False, data)))
    assert seen[0] < 5000
    if change == "large":
        assert [e["result"] for e in conversation_sessions.timeline("wang", 1) if e["stage"] == "execute"] == ["blocked"]


def test_every_choice_and_the_old_field_are_judged(plugin):
    who = types.SimpleNamespace(request_route=KINDS["chat"], **WHO)
    call = {"name": "Bash", "arguments": json.dumps({"command": BAD})}
    for msg in ({"tool_calls": [{"id": "c", "function": call}], "function_call": None}, {"tool_calls": None, "function_call": call}):
        r = Obj(id="r", choices=[{"index": i, "finish_reason": "stop", "message": {"content": "x", "tool_calls": None, "function_call": None} | (msg if i else {})} for i in range(2)])
        assert "vercel --" not in text([asyncio.run(plugin.connect().async_post_call_success_hook(asked("chat"), who, r))])


def test_the_log_is_not_stored_twice_and_observe_changes_nothing(plugin, monkeypatch):
    log = {"standard_logging_object": {"call_type": "acompletion", "id": "x"}}
    async def run(tap):
        await tap.async_log_success_event(log, None, None, None)
        n = len(tap.waiting)
        await asyncio.gather(*tap.tasks)
        return n
    assert asyncio.run(run(plugin.connect())) == 0
    monkeypatch.setenv("ADSS_MODE", "observe")
    assert asyncio.run(run(plugin.connect())) == 1
    for kind, stream in ALL:
        assert "vercel --" in text(asyncio.run(go(plugin.connect(), kind, [BAD], stream)))


@pytest.mark.parametrize("name", ["ADSS_MODE", "ADSS_ON_FAILURE"])
def test_a_wrong_setting_stops_the_start(plugin, monkeypatch, name):
    monkeypatch.setenv(name, "Enforce")
    with pytest.raises(ValueError):
        plugin.Tap()


def test_a_broken_store_does_not_open_the_gate(plugin, monkeypatch):
    monkeypatch.setattr(conversation_sessions, "record", lambda *a, **k: 1 / 0)
    assert "vercel --" not in text(asyncio.run(go(plugin.connect(), "chat", [BAD], False)))


def test_the_service_wants_a_token_for_a_verdict(plugin):
    from starlette.testclient import TestClient
    c = TestClient(gateway_log_import.app(plugin.norms, TOKEN))
    assert c.post("/v1/decide", json={}).status_code == 401
    assert c.post("/v1/decide", json={}, headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 422
