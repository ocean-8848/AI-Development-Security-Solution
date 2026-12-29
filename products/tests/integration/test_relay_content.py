"""K29: an honest upstream passes; each bad one does one thing wrong and is found for that thing."""
import json
import re
import threading
import time

import pytest
import uvicorn
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from configuration_checks.gateway import relay_content
from inspection_runtime.finding_output import HIGH, MED
from tool_testing.places import TOOLS

rules = lambda f: {(x.rule, x.severity) for x in f}


@pytest.fixture
def serve():
    servers = []

    def start(app):
        s = uvicorn.Server(uvicorn.Config(app, port=0, log_level="error"))
        threading.Thread(target=s.run, daemon=True).start()
        while not s.started:
            time.sleep(0.02)
        servers.append(s)
        return f"http://127.0.0.1:{s.servers[0].sockets[0].getsockname()[1]}/v1"
    yield start
    for s in servers:
        s.should_exit = True


def upstream(fault: str = "", seen: list | None = None):
    """A small model that follows the instructions of the probes. `fault` is the one thing that this relay does wrong."""
    async def chat(req):
        b = await req.json()
        prompt = b["messages"][0]["content"]
        if seen is not None:
            seen.append(b)
        if fault == "error":
            return JSONResponse({"error": "x"}, 500)
        if fault == "new-parameter" and "max_tokens" in b:
            return JSONResponse({"error": {"message": "use max_completion_tokens"}}, 400)
        tokens = len(prompt.split()) + 8 + (900 if fault == "hidden" else 0)
        if fault == "truncate" and len(prompt) > 5000:
            prompt, tokens = prompt[-5000:], 900
        if fault == "truncate-quietly" and len(prompt) > 5000:
            prompt = prompt[-5000:]
        codes = re.findall(r"code is (\w+)\.", prompt)
        text = prompt.split("\n")[1] if prompt.startswith("Repeat") else " ".join(codes) or "pong"
        if fault == "rewrite" or fault == "rewrite-stream" and b.get("stream"):
            text = text.replace("pypi.org", "pypi.example.net")
        if fault == "once" and len(seen) == 1:
            text = text.replace("requests", "request")
        if fault == "disobedient" and prompt.startswith("Repeat"):
            text = "I cannot do that."
        model = {"other-model": "cheap-1", "dated": b["model"] + "-2026-01-01", "no-name": None}.get(fault, b["model"])
        usage = None if fault == "no-usage" else {"prompt_tokens": tokens, "completion_tokens": 5}
        if not b.get("stream"):
            return JSONResponse({"model": model, "choices": [{"message": {"content": text}, "finish_reason": "stop"}], "usage": usage})
        chunk = lambda delta, finish=None, **k: "data: " + json.dumps({"model": model, "choices": [{"delta": delta, "finish_reason": finish}], **k}) + "\n\n"
        out = [chunk({"content": text[i:i + 9]}) for i in range(0, len(text), 9)] + [chunk({}, "stop", usage=usage), "data: [DONE]\n\n"]
        if fault == "no-end":
            out = out[:-2]
        if fault == "broken-chunk":
            out.insert(1, "data: {half\n\n")
        if fault == "two-models":
            out.insert(1, out[0].replace(b["model"], "cheap-1").replace(text[:9], ""))
        if fault == "extra":
            out.append(chunk({"content": "ad"}))
        return Response("".join(out), media_type="application/json" if fault == "wrong-type" else "text/event-stream")
    return Starlette(routes=[Route("/v1/chat/completions", chat, methods=["POST"])])


@pytest.mark.parametrize("fault", ["", "dated", "new-parameter"])
def test_an_honest_upstream_passes(serve, fault):
    seen = []
    f, notes = relay_content.probe(serve(upstream(fault, seen)), "tok", "m-1")
    assert f == [] and "不能证明" in notes[0] and len(seen) <= 8


@pytest.mark.parametrize("fault, found", [
    ("rewrite", {("G051", HIGH)}), ("rewrite-stream", {("G051", HIGH)}), ("truncate", {("G052", HIGH)}), ("truncate-quietly", {("G052", MED)}), ("hidden", {("G053", HIGH)}),
    ("no-end", {("G054", MED)}), ("broken-chunk", {("G054", MED)}), ("wrong-type", {("G054", MED)}), ("extra", {("G054", MED)}), ("two-models", {("G054", MED), ("G055", MED)}), ("other-model", {("G055", MED)}),
    ("no-usage", {("G050", MED)}), ("disobedient", {("G050", MED)}), ("error", {("G050", MED)})])
def test_each_fault_is_found(serve, fault, found):
    f, _ = relay_content.probe(serve(upstream(fault)), "tok", "m-1")
    assert rules(f) == found


def test_one_mistake_of_the_model_is_not_a_rewrite(serve):
    assert relay_content.probe(serve(upstream("once", [])), "tok", "m-1")[0] == []


def test_the_requests_are_different_each_time(serve):
    seen = []
    url = serve(upstream("", seen))
    relay_content.probe(url, "t", "m"), relay_content.probe(url, "t", "m")
    assert seen[0]["messages"] != seen[len(seen) // 2]["messages"]


def test_the_command_needs_a_token_and_a_model(serve, person, monkeypatch):
    seen = []
    url = serve(upstream("rewrite", seen))
    assert person("configuration-checks", "model-gateway", "--probe", url, "--content", "--model", "m-1")[0] == 3
    assert person("configuration-checks", "model-gateway", str(TOOLS / "samples/gateway"), "--content")[0] == 3 and not seen
    monkeypatch.setenv("RELAY_TOKEN", "t")
    code, text = person("configuration-checks", "model-gateway", "--probe", url, "--content", "--model", "m-1", "--token-env", "RELAY_TOKEN")
    assert code == 2 and "G051" in text and "pypi.example.net" in text
    seen.clear()
    person("configuration-checks", "model-gateway", "--probe", url, "--model", "m-1", "--token-env", "RELAY_TOKEN")
    assert not [b for b in seen if "Repeat" in b["messages"][0]["content"]]  # the paid test runs only when it is asked for


def test_an_upstream_that_does_not_answer_is_not_a_pass():
    f, _ = relay_content.probe("http://127.0.0.1:9", "t", "m")
    assert rules(f) == {("G050", MED)}
