"""AGT-23, DET-16: what came before a stop is decided by an order, not by a clock, and a stop holds up to the moment something goes out."""
import itertools
import sys

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from component_trust.component_scan import tool_fingerprint
from execution_control import agent_stop
from inspection_runtime.state_store import db
from security_policies import tool_call_policy
from tool_gateway import call_gateway
from tool_testing.answers import KNOWN
from tool_testing.places import TOOLS
from tool_testing.people import somebody

ROOT = TOOLS


def engine(trust="T1", **tool):
    p = tool_call_policy.Policy("a", {"s": {}}, {"s.t": tool_call_policy.ToolPolicy(**{"risk": "R0", **KNOWN, **tool})}, trust)
    return call_gateway.Engine(p)


@pytest.fixture
def policy(monkeypatch):
    monkeypatch.chdir(ROOT)
    p = tool_call_policy.Policy.load(ROOT / "examples/tool-call-policy.yaml")
    for s in p.servers.values():
        s["command"] = sys.executable
    return p


async def pins(policy):
    return {s: {t["name"]: tool_fingerprint(t) for t in ts} for s, ts in (await call_gateway.fetch_tools(policy)).items()}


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
    monkeypatch.setattr(agent_stop.time, "time", lambda: clock(next(n)))
    s = call_gateway.State()
    before = s.begin("bot", "工具调用")
    s.kill("bot", "演练")
    s.begin("bot", "工具调用")  # it reads the switch next and is refused
    e = s.stop_effect("bot")
    assert len(e["left"]) == 1 and e["verified"] is None and not agent_stop.stop_report(e)[0]
    s.end(before)
    assert s.stop_effect("bot")["left"] == [] and agent_stop.stop_report(s.stop_effect("bot"))[0]


def test_a_second_stop_after_resume_has_its_own_place_in_the_order():
    s = call_gateway.State()
    s.kill("bot", "一")
    s.resume("bot", somebody())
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
        assert e.state.resolve(rid, True, somebody())
    e.state.kill(stopped, "演练")
    with db() as c:
        c.execute("UPDATE gate_approvals SET status=? WHERE id=?", (state, rid))
    e.state.resume(stopped, somebody())
    assert (rid in [i for i, _, _ in e.state.pending()]) is (state == "pending" and not void)
    assert e.state.resolve(rid, True, somebody()) is (state == "pending" and not void)
    d = e.decide("s.t", {})
    assert (d.action, d.approval == rid) == (("needs_approval", False) if void else ("allow_log", True))


def test_the_stop_of_the_gateway_is_read_by_the_session_of_every_person():
    s = call_gateway.State()
    s.kill("hub", "演练")
    assert s.killed("hub:ann") and s.killed("hub") and not s.killed("hub2") and not s.killed("hu")


# ---------- the last look before something goes out ----------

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
