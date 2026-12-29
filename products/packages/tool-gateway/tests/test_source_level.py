"""AGT-01, AGT-08, AGT-09: a declaration cannot hide a change, an approval is for what the person saw, and a low source level finds its way through tasks and histories."""
import json

import pytest

from security_policies import tool_call_policy
from tool_gateway import call_gateway, shared_mcp_gateway
from tool_testing.answers import KNOWN
from tool_testing.places import TOOLS
from tool_testing.people import somebody


def engine(trust="T1", **tool):
    p = tool_call_policy.Policy("a", {"s": {}}, {"s.t": tool_call_policy.ToolPolicy(**{"risk": "R0", **KNOWN, **tool})}, trust)
    return call_gateway.Engine(p)


def memory_engine(task=None, **memory):
    tools = {"web.read": tool_call_policy.ToolPolicy("R0", "T4"), "mem.save": tool_call_policy.ToolPolicy("R1", "T1", writes=True, **{**KNOWN, "store": "notes"}),
             "mem.load": tool_call_policy.ToolPolicy("R0", **{"result_trust": "T2", "external": False, "store": "notes", **memory}), "pay.do": tool_call_policy.ToolPolicy("R2", **KNOWN)}
    return call_gateway.Engine(tool_call_policy.Policy("a", {}, tools), task=task)


def use(e, *tools):
    for t in tools:
        assert e.decide(t, {}).action in ("allow", "allow_log"), t
        e.observe(t, False, [])


EXAMPLE = TOOLS / "examples/shared-mcp-gateway.yaml"
CHANGES = [{"change": "delete"}, {"change": "schema"}, {"change": "permission"}, {"snapshot": True}, {"reversible": False}]


# ---------- 3. what a tool is declared to be ----------

@pytest.mark.parametrize("fact", CHANGES, ids=str)
def test_a_change_without_the_word_writes_is_a_write(tmp_path, fact):
    """The policy object can also be made by code, so the level does not rest on the loader alone."""
    for tool in (tool_call_policy.ToolPolicy("R1", external=False, store="none", **fact), tool_call_policy.ToolPolicy("R0", external=False, store="none", production=True, **fact)):
        assert tool_call_policy.writes_something(tool)
        assert call_gateway.Engine(tool_call_policy.Policy("a", {"s": {}}, {"s.t": tool}, "T4")).decide("s.t", {}).action in ("deny", "needs_approval")


def test_the_catalog_of_the_shared_gateway_has_the_same_rule(tmp_path):
    import yaml
    raw = yaml.safe_load(EXAMPLE.read_text("utf-8"))
    name = next(n for n, t in raw["tools"].items() if t["risk"] == "R0")
    raw["tools"][name] |= {"change": "delete", "production": True}
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(raw, allow_unicode=True), "utf-8")
    with pytest.raises((shared_mcp_gateway.HubError, tool_call_policy.PolicyError), match="矛盾"):
        shared_mcp_gateway.Catalog.load(tmp_path / "c.yaml")


# ---------- 3. what an approval is for ----------

@pytest.mark.parametrize("change", [
    lambda e: setattr(e.policy.tools["s.t"], "reversible", False), lambda e: setattr(e, "trust", "T2"), lambda e: setattr(e.policy.tools["s.t"], "result_trust", "T1"),
    lambda e: setattr(e.policy.tools["s.t"], "production", True), lambda e: setattr(e.policy, "calls_per_session", 7), lambda e: e.policy.servers.update(new={})],
    ids=["fact", "source", "result", "production", "budget", "server"])
def test_an_approval_ends_when_something_that_it_rests_on_changes(change):
    e = engine("T1", risk="R3", reversible=True)
    first = e.decide("s.t", {"n": 1})
    e.state.resolve(first.approval, True, somebody())
    change(e)
    again = e.decide("s.t", {"n": 1})
    assert again.action == "needs_approval" and again.approval != first.approval


def test_an_approval_holds_when_nothing_changed():
    e = engine("T1", risk="R3")
    rid = e.decide("s.t", {"n": 1}).approval
    e.state.resolve(rid, True, somebody())
    assert e.decide("s.t", {"n": 2}).action == "needs_approval" and e.decide("s.t", {"n": 1}).action == "allow_log"


# ---------- 4. tasks ----------

@pytest.mark.parametrize("depth", [1, 2, 4])
@pytest.mark.parametrize("read_by", ["first", "middle"])
def test_a_derived_task_takes_what_its_ancestors_read_later(depth, read_by):
    s = call_gateway.State()
    s.start_task("t0", somebody())
    for i in range(depth):
        s.start_task(f"t{i + 1}", somebody(), f"t{i}")
    last = f"t{depth}"
    child = memory_engine(last)
    assert child.decide("pay.do", {"n": 1}).action == "allow_log"
    use(memory_engine("t0" if read_by == "first" else f"t{depth - 1}"), "web.read")  # after the relation was made
    assert s.source_trust("task", last) == "T4"
    assert child.decide("pay.do", {"n": 1}).action == "deny", "also in a session that is open already"
    assert memory_engine(last).decide("pay.do", {"n": 1}).action == "deny"


def test_a_new_authorisation_is_the_only_border():
    s = call_gateway.State()
    s.start_task("a", somebody())
    s.start_task("b", somebody(), "a", checked="工单系统中的原始单据")
    s.start_task("c", somebody(), "b")
    use(memory_engine("a"), "web.read")
    assert [s.source_trust("task", t) for t in "abc"] == ["T4", "T1", "T1"]
    use(memory_engine("b"), "web.read")
    assert s.source_trust("task", "c") == "T4"


def test_a_relation_to_something_unknown_or_in_a_circle():
    s = call_gateway.State()
    s.start_task("a", somebody())
    s.start_task("b", somebody(), "a")
    from inspection_runtime.state_store import db
    with db() as c:
        c.execute("UPDATE gate_sources SET detail=? WHERE kind='task' AND name='a'", (json.dumps({"source": "b"}),))
    assert s.source_trust("task", "b") == "T1"  # ends
    with db() as c:
        c.execute("UPDATE gate_sources SET detail=? WHERE kind='task' AND name='a'", (json.dumps({"source": "gone"}),))
    assert s.source_trust("task", "b") == "T4"
