"""AGT-23, DET-16: what came before a stop is decided by an order, not by a clock, and a stop holds up to the moment something goes out."""
import asyncio
import base64
import json

import pytest

from execution_control import agent_stop
from execution_isolation import network_egress
from human_approval import reviewers
from incident_response import containment
from inspection_runtime.state_store import db
from model_gateway import model_routing
from nonhuman_identity import agent_identities
from tool_gateway import call_gateway, shared_mcp_gateway
from tool_testing.scenes.combined import hub  # noqa: F401 - fixtures
from tool_testing.scenes.model_gateway import gw  # noqa: F401 - fixtures
from tool_testing.scenes.nonhuman_identity import bot  # noqa: F401 - fixtures
from tool_testing.people import seed, somebody


def login(pid):
    return agent_identities.user_token(pid, audience=shared_mcp_gateway.HUB_AUD)


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("own", "business"), ("ann", "employee")):
        seed(p, p, r, f"010-{p}", "correct horse battery")


step = lambda case, do: next(s for s in containment.show(case)["steps"] if json.loads(s["step"]).get("do") == do)


# ---------- the last look before something goes out ----------

@pytest.mark.parametrize("stop", ["switch", "model", "identity"])
def test_no_provider_is_asked_after_a_stop(gw, monkeypatch, stop):
    import httpx2
    real, sent = httpx2.post, []

    def post(*a, **k):
        sent.append(k["json"]["model"])
        {"switch": lambda: call_gateway.State().kill("qa", "演练"), "model": lambda: model_routing.disable_model("cloud/b-1", "演练"), "identity": lambda: agent_identities.revoke_agent("qa", "演练")}[stop]()
        return real(*a, **k)
    gw.state["fail"] = {"cloud/a-1"}
    monkeypatch.setattr(httpx2, "post", post)
    r = gw()
    if stop == "model":  # the third provider may still answer
        assert sent == ["cloud/a-1", "local/c-1"] and r.status_code == 200
    else:
        assert sent == ["cloud/a-1"] and r.status_code == {"switch": 403, "identity": 401}[stop]


async def test_the_shared_gateway_looks_again_after_it_fetched_the_token(hub, monkeypatch):
    real = hub.credentials
    monkeypatch.setattr(hub, "credentials", lambda *a: (real(*a), hub.state.kill("mcp-hub", "演练"))[0])
    with pytest.raises(shared_mcp_gateway.HubError, match="Kill Switch"):
        await hub.call(login("dev"), "cli", "release.list", {})
    assert hub.sent == []


@pytest.mark.parametrize("where", ["name", "connection"])
async def test_the_proxy_looks_again_before_it_connects_and_before_it_sends(monkeypatch, where):
    got = []

    async def server(r, w):
        got.append(await r.read(100))
        w.close()
    up = await asyncio.start_server(server, "127.0.0.1", 0)
    op = up.sockets[0].getsockname()[1]
    stop = lambda: call_gateway.State().kill("bot", "演练")

    async def resolve(rule, host, port):
        if where == "name":
            stop()
        return "127.0.0.1"
    px = network_egress.Proxy(network_egress.Config({"bot": network_egress.Rule(["ok.example.com"], [op])}, {"pw": "bot"}))
    port, connect = await px.start(), asyncio.open_connection
    r, w = await connect("127.0.0.1", port)

    async def slow(*a, **k):
        pair = await connect(*a, **k)
        stop()
        return pair
    monkeypatch.setattr(network_egress, "resolve", resolve)
    if where == "connection":
        monkeypatch.setattr(network_egress.asyncio, "open_connection", slow)
    w.write(f"CONNECT ok.example.com:{op} HTTP/1.1\r\nProxy-Authorization: Basic ".encode() + base64.b64encode(b"bot:pw") + b"\r\n\r\nGET / HTTP/1.1\r\n\r\n")
    answer = await asyncio.wait_for(r.read(4000), 10)
    assert b" 200 " not in answer.split(b"\r\n")[0] and got in ([], [b""])


# ---------- the word of a person against what the program sees ----------

@pytest.mark.parametrize("note", ["已在后台处理", "确认停止"])
def test_a_receipt_does_not_outweigh_a_call_that_still_runs(staff, monkeypatch, note):
    bot()
    s = call_gateway.State()
    rid = s.begin("bot", "工具调用")
    monkeypatch.setattr(agent_stop, "STOP_WAIT", 0)
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    n = step(case, "kill_agent")["n"]
    after = containment.finish(case, n, "sec", note)
    assert step(case, "kill_agent")["status"] == "issued" and note in step(case, "kill_agent")["result"] and after["state"] == "partial"
    assert containment.verify(case, "sec")["state"] == "partial"
    s.end(rid)
    containment.verify(case, "sec")
    assert step(case, "kill_agent")["status"] == "done"


def test_a_step_that_a_person_confirmed_opens_again_when_the_thing_runs_again(staff, monkeypatch):
    bot()
    monkeypatch.setattr(agent_stop, "STOP_WAIT", 0)
    s = call_gateway.State()
    rid = s.begin("bot", "工具调用")
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    s.end(rid)
    containment.finish(case, step(case, "kill_agent")["n"], "sec", "看过，已停")
    assert step(case, "kill_agent")["status"] == "done"
    s.resume("bot", somebody(), case)
    containment.verify(case, "sec")
    assert step(case, "kill_agent")["status"] == "issued"


@pytest.mark.parametrize("do", sorted(set(containment.CHECKS) - {"kill_agent"}))
def test_every_step_that_the_program_can_check_is_checked_against_the_receipt(staff, monkeypatch, do):
    """The rule is about all of them, so none is named here."""
    bot()
    monkeypatch.setattr(agent_stop, "STOP_WAIT", 0)
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    n = step(case, "kill_agent")["n"]
    with db() as c:
        c.execute("UPDATE case_steps SET step=?, status='failed' WHERE case_id=? AND n=?", (json.dumps({"do": do, "with": {}}), case, n))
    monkeypatch.setitem(containment.CHECKS, do, lambda **k: ["还在运行"])
    containment.finish(case, n, "sec", "已处理")
    assert next(x for x in containment.show(case)["steps"] if x["n"] == n)["status"] != "done"
    monkeypatch.setitem(containment.CHECKS, do, lambda **k: [containment.Unseen("程序看不到")])
    containment.finish(case, n, "sec", "已处理")
    assert next(x for x in containment.show(case)["steps"] if x["n"] == n)["status"] == "done"
