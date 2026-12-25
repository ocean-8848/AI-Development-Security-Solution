"""AGT-23, DET-16: what came before a stop is decided by an order, not by a clock, and a stop holds up to the moment something goes out."""
import asyncio
import base64
import itertools
import json
import sys

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from test_data import gw  # noqa: F401 - fixture
from test_call_gateway import engine, pins
from test_shared_mcp_gateway import hub, login  # noqa: F401 - fixture
from test_stop_effect import bot, events, staff, step  # noqa: F401 - fixture

from execution_isolation import network_egress
from incident_response import containment
from inspection_runtime.state_store import db
from model_gateway import model_routing
from nonhuman_identity import agent_identities
from security_policies import tool_call_policy
from tool_gateway import call_gateway, shared_mcp_gateway


def server_policy(tmp_path):
    ran = tmp_path / "ran"
    (tmp_path / "s.py").write_text(f"""from fastmcp import FastMCP
m = FastMCP("s")
@m.tool
def touch() -> str:
    open({str(ran)!r}, "a").write("x")
    return "ok"
m.run(show_banner=False)
""")
    tool = tool_call_policy.ToolPolicy("R0", external=False, reversible=True, change="none", store="none")
    return tool_call_policy.Policy("a", {"s": {"command": sys.executable, "args": [str(tmp_path / "s.py")]}}, {"s.touch": tool}, "T1"), ran


# ---------- the order ----------

@pytest.mark.parametrize("clock", [lambda n: 1000.0, lambda n: 1000.0 - n, lambda n: 1000.0 + n], ids=["stands still", "runs backwards", "runs forwards"])
def test_what_began_before_the_stop_is_left_whatever_the_clock_says(monkeypatch, clock):
    n = itertools.count()
    monkeypatch.setattr(call_gateway.time, "time", lambda: clock(next(n)))
    s = call_gateway.State()
    before = s.begin("bot", "工具调用")
    s.kill("bot", "演练")
    s.begin("bot", "工具调用")  # it reads the switch next and is refused
    e = s.stop_effect("bot")
    assert len(e["left"]) == 1 and e["verified"] is None and not call_gateway.stop_report(e)[0]
    s.end(before)
    assert s.stop_effect("bot")["left"] == [] and call_gateway.stop_report(s.stop_effect("bot"))[0]


def test_a_second_stop_after_resume_has_its_own_place_in_the_order():
    s = call_gateway.State()
    s.kill("bot", "一")
    s.resume("bot")
    rid = s.begin("bot", "工具调用")
    s.kill("bot", "二")
    assert len(s.stop_effect("bot")["left"]) == 1
    s.end(rid)
    assert s.stop_effect("bot")["left"] == []


def test_a_call_from_a_version_without_the_order_counts_as_before():
    s = call_gateway.State()
    s.kill("bot", "演练")
    rid = s.begin("bot", "工具调用")
    with db() as c:
        c.execute("DELETE FROM gate_order WHERE kind='call' AND id=?", (rid,))
    assert len(s.stop_effect("bot")["left"]) == 1


# ---------- the queue ----------

@pytest.mark.parametrize("stopped", ["a", "*"])
@pytest.mark.parametrize("when", ["request", "consume"])
def test_a_stop_between_the_look_and_the_queue(monkeypatch, when, stopped):
    e = engine(risk="R3")
    s, real = e.state, getattr(e.state, when)
    monkeypatch.setattr(s, when, lambda *a: (s.kill(stopped, "演练"), real(*a))[1])
    d = e.decide("s.t", {})
    assert d.action == "deny" and "Kill Switch" in d.reasons[0] and not d.approval and s.pending() == []


@pytest.mark.parametrize("stopped,agent,void", [("a", "a", True), ("*", "a", True), ("hub", "hub:ann", True), ("hub", "hub2", False), ("hub:ann", "hub:bob", False)])
@pytest.mark.parametrize("state", ["pending", "approved"])
def test_a_request_from_before_a_stop_never_counts_again(stopped, agent, void, state):
    """Also when the stop did not see the row, as with a process that wrote it late."""
    e = call_gateway.Engine(tool_call_policy.Policy(agent, {"s": {}}, {"s.t": tool_call_policy.ToolPolicy("R3")}, "T1"))
    rid = e.decide("s.t", {}).approval
    if state == "approved":
        assert e.state.resolve(rid, True)
    e.state.kill(stopped, "演练")
    with db() as c:
        c.execute("UPDATE gate_approvals SET status=? WHERE id=?", (state, rid))
    e.state.resume(stopped)
    assert (rid in [i for i, _, _ in e.state.pending()]) is (state == "pending" and not void)
    assert e.state.resolve(rid, True) is (state == "pending" and not void)
    d = e.decide("s.t", {})
    assert (d.action, d.approval == rid) == (("needs_approval", False) if void else ("allow_log", True))


def test_the_stop_of_the_gateway_is_read_by_the_session_of_every_person():
    s = call_gateway.State()
    s.kill("hub", "演练")
    assert s.killed("hub:ann") and s.killed("hub") and not s.killed("hub2") and not s.killed("hu")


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


async def test_the_gateway_of_one_agent_looks_again_before_the_call(tmp_path, monkeypatch):
    policy, ran = server_policy(tmp_path)
    e = call_gateway.Engine(policy)
    async with Client(call_gateway.build(policy, e, await pins(policy))) as c:
        await c.call_tool("s_touch", {})
        assert ran.read_text() == "x"
        monkeypatch.setattr(e, "decide", lambda *a, _real=e.decide: (_real(*a), e.state.kill("a", "演练"))[0])
        with pytest.raises(ToolError, match="Kill Switch"):
            await c.call_tool("s_touch", {})
        assert ran.read_text() == "x"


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
    monkeypatch.setattr(call_gateway, "STOP_WAIT", 0)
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
    monkeypatch.setattr(call_gateway, "STOP_WAIT", 0)
    s = call_gateway.State()
    rid = s.begin("bot", "工具调用")
    case = containment.run("contain-agent", {"agent": "bot"}, "sec")
    s.end(rid)
    containment.finish(case, step(case, "kill_agent")["n"], "sec", "看过，已停")
    assert step(case, "kill_agent")["status"] == "done"
    s.resume("bot", case)
    containment.verify(case, "sec")
    assert step(case, "kill_agent")["status"] == "issued"


@pytest.mark.parametrize("do", sorted(set(containment.CHECKS) - {"kill_agent"}))
def test_every_step_that_the_program_can_check_is_checked_against_the_receipt(staff, monkeypatch, do):
    """The rule is about all of them, so none is named here."""
    bot()
    monkeypatch.setattr(call_gateway, "STOP_WAIT", 0)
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
