"""AGT-01, AGT-08, AGT-09: a declaration cannot hide a change, an approval is for what the person saw, and a low source level finds its way through tasks and histories."""
import pytest

from conversation_records import conversation_sessions
from inspection_runtime.state_store import Audit
from model_gateway import model_routing
from security_policies import tool_call_intent
from tool_testing.places import TOOLS
from tool_testing.scenes.model_gateway import gw  # noqa: F401 - fixtures

events = lambda name: [e for e in Audit().read() if e["event"] == name]
NORMS = TOOLS / "examples/norms.yaml"


@pytest.fixture
def norms():
    return tool_call_intent.Norms.load(NORMS)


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


# ---------- 4. histories ----------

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
