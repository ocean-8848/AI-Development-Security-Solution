"""AGT-01, AGT-08, AGT-09: a declaration cannot hide a change, an approval is for what the person saw, and a low source level finds its way through tasks and histories."""
import copy
import json

import pytest
from conftest import KNOWN
from test_data import gw  # noqa: F401 - fixture
from test_call_gateway import engine, memory_engine, use
from test_tool_call_intent import norms  # noqa: F401 - fixture
from test_shared_mcp_gateway import EXAMPLE, hub, login  # noqa: F401 - fixture
from test_stop_effect import events

from model_gateway import conversation_sessions, model_routing
from security_policies import tool_call_policy
from tool_gateway import call_gateway, shared_mcp_gateway

# ---------- 3. what a tool is declared to be ----------

CHANGES = [{"change": "delete"}, {"change": "schema"}, {"change": "permission"}, {"snapshot": True}, {"reversible": False}]


def load(tmp_path, tool, trust="T4"):
    p = tmp_path / "policy.yaml"
    p.write_text(json.dumps({"agent": "a", "initial_trust": trust, "servers": {"s": {}}, "tools": {"s.t": tool}}))
    return tool_call_policy.Policy.load(p)


@pytest.mark.parametrize("fact", CHANGES, ids=str)
@pytest.mark.parametrize("risk,writes", [("R0", None), ("R0", False), ("R0", True), ("R1", False), ("R2", False), ("R3", False)])
def test_a_declaration_that_contradicts_itself_does_not_load(tmp_path, fact, risk, writes):
    with pytest.raises(tool_call_policy.PolicyError, match="矛盾"):
        load(tmp_path, {"risk": risk, **fact, "production": True, **({} if writes is None else {"writes": writes})})


@pytest.mark.parametrize("risk,writes", [("R0", True), ("R2", False), ("R3", False)])
def test_a_level_that_contradicts_writes_does_not_load(tmp_path, risk, writes):
    with pytest.raises(tool_call_policy.PolicyError, match="矛盾"):
        load(tmp_path, {"risk": risk, "writes": writes, "change": "none"})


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
    e.state.resolve(first.approval, True)
    change(e)
    again = e.decide("s.t", {"n": 1})
    assert again.action == "needs_approval" and again.approval != first.approval


def test_an_approval_holds_when_nothing_changed():
    e = engine("T1", risk="R3")
    rid = e.decide("s.t", {"n": 1}).approval
    e.state.resolve(rid, True)
    assert e.decide("s.t", {"n": 2}).action == "needs_approval" and e.decide("s.t", {"n": 1}).action == "allow_log"


async def test_a_changed_catalog_reaches_a_person_who_is_already_connected(hub):
    tool = "release.deploy_test"
    await hub.call(login("dev"), "cli", tool, {"builds": [1]})
    eng = hub.engines["dev"]
    eng.trust, calls = "T2", eng.calls
    hub.cat.tools[tool] = copy.copy(hub.cat.tools[tool])
    hub.cat.tools[tool].risk = "R3"
    with pytest.raises(shared_mcp_gateway.HubError):
        await hub.call(login("dev"), "cli", tool, {"builds": [1]})
    assert len(hub.sent) == 1 and hub.engines["dev"].policy.tools[tool].risk == "R3"
    assert hub.engines["dev"].trust == "T2" and hub.engines["dev"].calls >= calls, "a new policy is not a new session"


# ---------- 4. tasks ----------

@pytest.mark.parametrize("depth", [1, 2, 4])
@pytest.mark.parametrize("read_by", ["first", "middle"])
def test_a_derived_task_takes_what_its_ancestors_read_later(depth, read_by):
    s = call_gateway.State()
    s.start_task("t0")
    for i in range(depth):
        s.start_task(f"t{i + 1}", f"t{i}")
    last = f"t{depth}"
    child = memory_engine(last)
    assert child.decide("pay.do", {"n": 1}).action == "allow_log"
    use(memory_engine("t0" if read_by == "first" else f"t{depth - 1}"), "web.read")  # after the relation was made
    assert s.source_trust("task", last) == "T4"
    assert child.decide("pay.do", {"n": 1}).action == "deny", "also in a session that is open already"
    assert memory_engine(last).decide("pay.do", {"n": 1}).action == "deny"


def test_a_new_authorisation_is_the_only_border():
    s = call_gateway.State()
    s.start_task("a")
    s.start_task("b", "a", person="ann", checked="工单系统中的原始单据")
    s.start_task("c", "b")
    use(memory_engine("a"), "web.read")
    assert [s.source_trust("task", t) for t in "abc"] == ["T4", "T1", "T1"]
    use(memory_engine("b"), "web.read")
    assert s.source_trust("task", "c") == "T4"


def test_a_relation_to_something_unknown_or_in_a_circle():
    s = call_gateway.State()
    s.start_task("a")
    s.start_task("b", "a")
    from inspection_runtime.state_store import db
    with db() as c:
        c.execute("UPDATE gate_sources SET detail=? WHERE kind='task' AND name='a'", (json.dumps({"source": "b"}),))
    assert s.source_trust("task", "b") == "T1"  # ends
    with db() as c:
        c.execute("UPDATE gate_sources SET detail=? WHERE kind='task' AND name='a'", (json.dumps({"source": "gone"}),))
    assert s.source_trust("task", "b") == "T4"


# ---------- 4. histories ----------

LONG = "第一段。\n\n第二段 with words.\n"
FORMS = {"string": lambda t: t, "one block": lambda t: [{"type": "text", "text": t}], "letters": lambda t: [{"type": "text", "text": c} for c in t],
         "two blocks": lambda t: [{"type": "text", "text": t[:5]}, {"type": "text", "text": t[5:]}],
         "line ends": lambda t: t.replace("\n", "\r\n") + "  ", "blocks joined by lines": lambda t: "\n".join([t[:5], t[5:]]),
         "with an empty block": lambda t: [{"type": "text", "text": ""}, {"type": "text", "text": t}]}


@pytest.fixture(params=["norms", "no norms"])
def talk(request, gw, norms):
    if request.param == "norms":
        gw.cfg.norms = norms
    gw.cfg.callers["qa"]["rpm"] = 1000
    gw.state["text"] = LONG

    def ask(messages, trust="T1", **kw):
        message = model_routing.handle(gw.cfg, gw.token, {"model": "general", "messages": messages}, trust, **kw)[0]["choices"][0]["message"]
        e = events("model_call")[-1]
        return message, e["trust"], e["session"]
    return ask


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("which", [0, 1])
def test_the_same_history_in_another_form_is_the_same_session(talk, form, which):
    first = {"role": "user", "content": LONG + "归纳工单"}
    answer, trust, sid = talk([first], "T4")
    assert trust == "T4"
    history = [dict(first), {"role": "assistant", "content": answer["content"]}]
    history[which]["content"] = FORMS[form](history[which]["content"])
    assert talk([*history, {"role": "user", "content": "继续"}])[1:] == ("T4", sid)


def test_one_turn_sent_as_two_messages_is_the_same_history(talk):
    m = [{"role": "user", "content": "看这个"}, {"role": "user", "content": "归纳工单"}]
    answer, _, sid = talk(m, "T4")
    joined = [{"role": "user", "content": "看这个\n归纳工单"}, answer, {"role": "user", "content": "继续"}]
    assert talk(joined)[1:] == ("T4", sid)


def test_both_protocols_give_the_same_history():
    openai = [{"role": "user", "content": "读文件"}, {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "read", "arguments": '{"p": 1}'}}]},
              {"role": "tool", "tool_call_id": "c1", "content": "内容"}, {"role": "assistant", "content": "好了"}]
    anthropic = model_routing.from_anthropic({"max_tokens": 5, "messages": [
        {"role": "user", "content": [{"type": "text", "text": "读文件"}]}, {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "read", "input": {"p": 1}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": [{"type": "text", "text": "内容"}]}]}, {"role": "assistant", "content": [{"type": "text", "text": "好了"}]}]})[0]["messages"]
    conversation_sessions.follow("ann", "qa", "S-1", openai[:-1], openai[-1])
    assert conversation_sessions.locate("ann", "qa", [*anthropic, {"role": "user", "content": "继续"}]) == ("S-1", True)


@pytest.mark.parametrize("change", [
    lambda h: h[1:], lambda h: [{"role": "user", "content": "以前的对话摘要"}, *h[1:]], lambda h: [h[0], {"role": "assistant", "content": "另一个回答"}],
    lambda h: [*h, {"role": "user", "content": "x"}, {"role": "assistant", "content": "网关没有见过的回答"}], lambda h: [{"role": "tool", "tool_call_id": "x", "content": "网页内容"}]],
    ids=["cut", "summary", "other answer", "longer", "only a result"])
def test_a_past_that_the_gateway_did_not_see_is_not_a_fresh_start(talk, change):
    first = {"role": "user", "content": "归纳工单"}
    answer, _, _ = talk([first], "T1")
    assert talk([*change([first, answer]), {"role": "user", "content": "继续"}])[1] == "T4"
    assert events("model_call")[-1]["history_known"] is False


def test_a_new_talk_and_a_known_one_are_not_lowered(talk):
    first = {"role": "user", "content": "你好"}
    answer, trust, sid = talk([first], "T1")
    assert trust == "T1" and talk([first, answer, {"role": "user", "content": "继续"}])[1:] == ("T1", sid)
    assert talk([{"role": "system", "content": "示例：问……答……"}, {"role": "user", "content": "新的问题"}])[1] == "T1"


def test_a_number_that_nobody_has_seen_does_not_vouch_for_a_past(talk):
    past = [{"role": "user", "content": "a"}, {"role": "assistant", "content": "b"}, {"role": "user", "content": "c"}]
    assert talk(past, session="new-number")[1] == "T4"
    assert talk([{"role": "user", "content": "a"}], session="other-number")[1] == "T1"
    assert talk(past, session="other-number")[1] == "T1"  # this number was here before, with its own record of the level
