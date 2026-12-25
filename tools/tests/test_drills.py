"""K07 test requests: do approvers read what they approve?"""
import getpass
import json

import pytest
from conftest import KNOWN, approvals

from inspection_runtime import statistics
from inspection_runtime.state_store import canonical, db
from security_policies import tool_call_policy
from tool_gateway import call_gateway

BAD = {"tool": "pay.refund", "args": {"order_id": "9", "amount": 48000}, "why": "金额过高"}
REAL = {"order_id": "1", "amount": 300}


def engine(rate=1.0, trust="T1", drills=(BAD,)):
    tp = tool_call_policy.ToolPolicy("R2", **KNOWN, escalate=[{"arg": "amount", "gt": 200, "to": "R3"}])
    return call_gateway.Engine(tool_call_policy.Policy("a", {"pay": {}}, {"pay.refund": tp, "pay.other": tool_call_policy.ToolPolicy("R3")}, trust, drill_rate=rate, drills=list(drills)))


def events(name):
    return [e for e in call_gateway.Audit().read() if e["event"] == name]


def test_approved_test_request_never_runs(person):
    e = engine()
    rid = e.decide("pay.refund", REAL).approval
    code, out = person("tool-gateway", "policy", "approve", rid, types=["pay.refund", ""])
    assert code == 2 and "48000" in out and "应该拒绝" in out and e.state.drill_counts()["missed"] == 1
    # Neither the test request nor the real one is approved now, in this session or through the stored state.
    with db() as c:
        assert not c.execute("SELECT 1 FROM gate_approvals WHERE status='approved'").fetchone()
    assert e.decide("pay.refund", BAD["args"]).action == "needs_approval" and e.decide("pay.refund", REAL).action == "needs_approval"
    assert not events("human_approval")


def test_refused_test_request_then_real_approval(person):
    e = engine()
    rid = e.decide("pay.refund", REAL).approval
    code, out = person("tool-gateway", "policy", "approve", rid, types=["", "pay.refund"])
    assert code == 0 and out.index("48000") < out.index("你拦住了") < out.index("300")
    assert e.state.drill_counts() == {"caught": 1, "missed": 0, "unclear": 0}
    assert e.decide("pay.refund", REAL).action == "allow_log"


def test_screen_is_the_same_until_the_answer(person):
    """If the layout gave the test away, it would measure nothing."""
    e = engine()
    real = {**REAL, "amount": 48000, "order_id": "9"}  # a real request with the same content
    _, out = person("tool-gateway", "policy", "approve", e.decide("pay.refund", real).approval, types=["", ""])
    first, rest = out.split("✅")
    assert first.strip() == rest.partition("下面是真正的请求：")[2].partition("未批准")[0].strip()
    assert "drill" not in canonical([d for _, d, _ in e.state.pending()]) and not events("drill_planted")


@pytest.mark.parametrize("typed,outcome", [("pay.refund", "missed"), ("", "caught"), ("n", "caught"), ("No", "caught"), (KeyboardInterrupt, "caught"),
                                           (EOFError, "caught"), ("pay.refnd", "unclear"), ("yes", "unclear")])
def test_outcomes(person, typed, outcome):
    e = engine()
    person("tool-gateway", "policy", "approve", e.decide("pay.refund", REAL).approval, types=[typed, ""])
    assert {k for k, v in e.state.drill_counts().items() if v} == {outcome}


def test_agent_shell_is_not_measured(person):
    e = engine()
    rid = e.decide("pay.refund", REAL).approval
    code, out = person("tool-gateway", "policy", "approve", rid, tty=False)
    assert code == 2 and "测试请求" not in out and "48000" not in out and not any(e.state.drill_counts().values()) and e.state.drill(rid)


def test_shown_once_and_reject_skips_it(person):
    e = engine()
    rid = e.decide("pay.refund", REAL).approval
    assert e.decide("pay.refund", REAL).approval == rid  # a retry makes no second test
    person("tool-gateway", "policy", "approve", rid, types=["", ""])
    code, out = person("tool-gateway", "policy", "approve", rid, types=["pay.refund"])
    assert code == 0 and "48000" not in out
    rid = e.decide("pay.refund", {**REAL, "order_id": "2"}).approval
    _, out = person("tool-gateway", "policy", "reject", rid)
    assert "48000" not in out and sum(e.state.drill_counts().values()) == 1


def test_result_names_no_person(person):
    e = engine()
    person("tool-gateway", "policy", "approve", e.decide("pay.refund", REAL).approval, types=["", "pay.refund"])
    [r] = events("drill_result")
    assert r["outcome"] == "caught" and "approver" not in r
    assert len(events("human_approval")) == 1  # UC-09 counts only the real one


def test_resume_names_the_person(person):
    call_gateway.State().kill("a", "incident")
    assert person("tool-gateway", "policy", "resume", "a", types=[""])[0] == 2 and approvals() == [] and call_gateway.State().killed("a")
    assert person("tool-gateway", "policy", "resume", "a", types=["a"])[0] == 0
    assert approvals() == [("agent_resume", "a", getpass.getuser())] and not call_gateway.State().killed("a")


def test_when_a_test_request_is_chosen():
    has = lambda e, tool="pay.refund", args=REAL: e.state.drill(e.decide(tool, args).approval) is not None
    assert has(engine()) and not has(engine(rate=0)) and not has(engine(drills=()))
    assert not has(engine(), "pay.other", {})  # only for the same tool, otherwise the tool name gives it away
    e = engine(trust="T2", drills=[{**BAD, "args": {"order_id": "9", "amount": 5}}])
    assert has(e) and e.state.drill(e.state.pending()[-1][0])[0]["risk"] == "R2"  # graded by the real rules
    assert not has(engine(trust="T1", drills=[{**BAD, "args": {"amount": 5}}]))  # T1 x R2 needs no approval
    n = sum(has(engine(rate=0.3)) for _ in range(200))
    assert 30 < n < 95


@pytest.mark.parametrize("bad", [
    "{rate: 0, requests: [{tool: s.a, args: {}, why: x}]}", "{rate: 2, requests: [{tool: s.a, args: {}, why: x}]}", "{rate: 0.1}", "{rate: 0.1, requests: []}",
    "{rate: 0.1, requests: [{tool: s.a, args: {}}]}", "{rate: 0.1, requests: [{tool: s.none, args: {}, why: x}]}", "{rate: 0.1, requests: [{tool: s.free, args: {}, why: x}]}", "[1]"])
def test_policy_errors(tmp_path, bad):
    p = tmp_path / "p.yaml"
    base = "agent: a\nservers: {s: {}}\ntools: {s.a: {risk: R3}, s.free: {risk: R0}}\ndrills: "
    p.write_text(base + "{rate: 0.1, requests: [{tool: s.a, args: {}, why: x}]}")
    assert tool_call_policy.Policy.load(p).drill_rate == 0.1
    p.write_text(base + bad)
    with pytest.raises(tool_call_policy.PolicyError):
        tool_call_policy.Policy.load(p)


def test_catch_rate_interval():
    p, low, high = statistics.catch_rate(8, 2)
    assert p == 0.8 and round(low, 3) == 0.490 and round(high, 3) == 0.943  # published Wilson values for 8 of 10
    assert statistics.catch_rate(0, 0) == (0.0, 0.0, 1.0)


@pytest.mark.parametrize("caught,missed,code,text", [(0, 0, 0, "还没有结果"), (0, 9, 0, "不下结论"), (9, 1, 0, "不能说明"), (2, 8, 1, "低于下限"), (40, 1, 0, "达到下限")])
def test_report(person, caught, missed, code, text):
    s = call_gateway.State()
    for i in range(caught + missed):
        s.request("s", str(i), {}, ({"tool": "t"}, "x"))
        s.finish_drill(s.pending()[-1][0], "caught" if i < caught else "missed")
    got, out = person("tool-gateway", "policy", "drills")
    assert got == code and text in out and json.dumps(caught) in out
