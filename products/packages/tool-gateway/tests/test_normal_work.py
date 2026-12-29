"""Normal work that a control used to stop. Each case names the test that keeps the attack out: a relaxed rule must fail there, not here."""
import json
import sys

import pytest
from fastmcp import Client

from inspection_runtime.state_store import db
from security_policies import tool_call_policy
from security_policies.model_review import Judgement
from security_policies.tool_call_policy import ToolPolicy
from tool_gateway import call_gateway
from tool_testing.answers import KNOWN
from tool_testing.places import TOOLS
from tool_testing.people import somebody

ROOT = TOOLS


@pytest.fixture
def policy(monkeypatch):
    monkeypatch.chdir(ROOT)
    p = tool_call_policy.Policy.load(ROOT / "examples/tool-call-policy.yaml")
    for s in p.servers.values():
        s["command"] = sys.executable
    return p


def events(name):
    return [e for e in call_gateway.Audit().read() if e["event"] == name]


# ---------- 5. a server changes one tool (attack: test_changed_or_unpinned_server_is_refused) ----------

async def test_a_new_registration_reaches_a_gateway_that_runs(policy):  # noqa: F811
    call_gateway.write_pins(policy, {s: call_gateway.fingerprints(t) for s, t in (await call_gateway.fetch_tools(policy)).items()}, somebody(), "PASS")
    policy.servers["mail"]["args"].append("--rug-pull")
    e = call_gateway.Engine(policy)
    async with Client(call_gateway.build(policy, e)) as c:
        send = lambda: c.call_tool("mail_send", {"to": "a@example.com", "body": "x"}, raise_on_error=False)
        assert (await send()).is_error and "mail_read_inbox" in {t.name for t in await c.list_tools()}
        assert "变更 send" in events("server_refused")[-1]["reason"] and events("server_refused")[-1]["tools"] == ["send"]
        call_gateway.write_pins(policy, {s: call_gateway.fingerprints(t) for s, t in (await call_gateway.fetch_tools(policy)).items()}, somebody(), "PASS")
        assert not (await send()).is_error and "mail_send" in {t.name for t in await c.list_tools()}
        call_gateway.pins_path(policy).write_text("{", "utf-8")  # what cannot be read registers nothing
        assert (await send()).is_error and await c.list_tools() == []


def test_an_agent_does_not_replace_a_registration(policy, person, monkeypatch):  # noqa: F811
    async def fetch(_):
        return {"mail": [{"name": "send", "description": "Send an e-mail.", "inputSchema": {"type": "object"}}]}
    monkeypatch.setattr(call_gateway, "fetch_tools", fetch)
    argv = ("tool-gateway", "policy", "pin", "examples/tool-call-policy.yaml")
    assert person(*argv, "--llm", "off", tty=False)[0] == 2 and call_gateway.read_pins(policy) == {}, "no model looked at the tools, so a person does"
    monkeypatch.setattr("component_trust.component_scan.judge", lambda kind, files: (Judgement(verdict="benign", summary="ok", findings=[]), "fake"))
    assert person(*argv, tty=False)[0] == 0 and person(*argv, tty=False)[0] == 0, "the first registration, and the same one again"
    pins = call_gateway.read_pins(policy)
    pins["mail"]["send"] = "another"
    call_gateway.write_pins(policy, pins, somebody(), "PASS")
    assert person(*argv, tty=False)[0] == 2 and call_gateway.read_pins(policy) == pins
    code, out = person(*argv, types=["pin"])
    assert code == 0 and "mail：变更 send" in out and call_gateway.read_pins(policy) != pins and events("human_approval")[-1]["changes"] == {"mail": ["send"]}


def test_an_approval_ends_with_the_registration_of_its_tool():
    e = engine(risk="R3")
    e.registered["s.t"] = "a"
    e.state.resolve(e.decide("s.t", {}).approval, True, somebody())
    e.registered["s.t"] = "b"
    assert e.decide("s.t", {}).action == "needs_approval"


def engine(trust="T2", state=None, limits=None, **tool):
    p = tool_call_policy.Policy("a", {"s": {}}, {"s.t": ToolPolicy(**{"risk": "R2", **KNOWN, **tool}), "s.w": ToolPolicy("R1", **{**KNOWN, "writes": True}), "s.r": ToolPolicy("R0", writes=False)},
                                trust, **(limits or {}))
    return call_gateway.Engine(p, state)


def approved(**k):
    e = engine(repeatable=True, **k)
    assert e.state.resolve(e.decide("s.t", {"n": 1}).approval, True, somebody())
    assert e.decide("s.t", {"n": 1}).action == "allow_log"
    return e


# ---------- 6. the same call again (attack: test_approval_is_single_use_and_bound_to_arguments, test_an_approval_ends_when_something_that_it_rests_on_changes) ----------

def test_the_same_call_again_uses_the_approval_for_a_short_time():
    e = approved()
    e.decide("s.r", {})
    again = [e.decide("s.t", {"n": 1}) for _ in range(3)]
    assert [d.action for d in again] == ["allow_log", "allow_log", "needs_approval"]
    assert any("沿用批准" in r for r in again[0].reasons) and again[0].approval and events("decision")[-3]["approval"] == again[0].approval


@pytest.mark.parametrize("change", [
    lambda e: setattr(e, "trust", "T3"),
    lambda e: setattr(e, "session", "another"),
    lambda e: setattr(e.policy, "amount_per_call", 5),
    lambda e: e.registered.update({"s.t": "another"}),
    lambda e: e.decide("s.w", {}),
    lambda e: (e.state.kill("a", "x"), e.state.resume("a", somebody())),
    lambda e: later(11),
], ids=["source level", "session", "policy", "registration", "another write", "stop", "time"])
def test_a_repeat_ends_with_everything_that_the_approval_rests_on(change):
    e = approved()
    change(e)
    assert e.decide("s.t", {"n": 1}).action == "needs_approval"


def later(minutes):
    with db() as c:
        c.execute("UPDATE gate_repeats SET until=until-?", (minutes * 60,))


def test_a_repeat_covers_no_other_arguments():
    assert approved().decide("s.t", {"n": 2}).action == "needs_approval"


@pytest.mark.parametrize("k", [{"limits": {"repeat_uses": 0}}, {"limits": {"repeat_minutes": 0}}])
def test_repeats_can_be_turned_off(k):
    assert approved(**k).decide("s.t", {"n": 1}).action == "needs_approval"


def test_a_level_that_rises_to_r3_is_confirmed_each_time():
    e = engine(repeatable=True, escalate=[{"arg": "n", "gt": 0, "to": "R3"}])
    e.state.resolve(e.decide("s.t", {"n": 1}).approval, True, somebody())
    assert [e.decide("s.t", {"n": 1}).action for _ in range(2)] == ["allow_log", "needs_approval"]


def test_the_approver_reads_what_the_yes_covers(person):
    e = engine(repeatable=True)
    rid = e.decide("s.t", {"n": 1}).approval
    code, out = person("tool-gateway", "policy", "approve", rid, types=["s.t"])
    assert code == 0 and "10 分钟内，完全相同的操作还可以再执行 2 次" in out
    rid = engine().decide("s.t", {"n": 1}).approval
    assert "只批准这一次" in person("tool-gateway", "policy", "approve", rid, types=["s.t"])[1]


# ---------- 7. the budget before the question (attack: test_budget_kill_whitelist_and_call_limit, test_a_used_up_budget_is_denied_and_never_asks) ----------

def test_a_budget_that_is_used_up_asks_nobody():
    e = engine(daily_sum={"arg": "n", "max": 10})
    assert e.state.reserve("a", "s.t", 8, 10)
    d = e.decide("s.t", {"n": 5})
    assert d.action == "deny" and any("超过当日累计上限" in r for r in d.reasons) and any("批准不能增加额度" in r for r in d.reasons)
    assert e.state.pending() == []


def test_a_budget_that_ran_out_after_the_approval_still_denies():
    e = engine(daily_sum={"arg": "n", "max": 10})
    e.state.resolve(e.decide("s.t", {"n": 5}).approval, True, somebody())
    e.state.reserve("a", "s.t", 8, 10)
    assert e.decide("s.t", {"n": 5}).action == "deny"


def test_asking_again_and_running_what_was_approved_is_one_call():
    e = engine(limits={"calls_per_session": 1})
    rid = e.decide("s.t", {"n": 1}).approval
    assert [e.decide("s.t", {"n": 1}).approval for _ in range(3)] == [rid] * 3 and e.calls == 1
    e.state.resolve(rid, True, somebody())
    assert e.decide("s.t", {"n": 1}).action == "allow_log"
    for args in ({"n": 1}, {"n": 2}):  # the next operation is over the limit, and nobody is asked
        assert e.decide("s.t", args).action == "deny"
    assert e.state.pending() == []


# ---------- 3, 4. the same report and the same card again (attack: test_shared_state.py::test_an_approval_does_not_count_for_a_later_check_result

def test_two_runs_of_a_check_are_two_results(capsys):
    from inspection_runtime.finding_output import conclude
    runs = []
    for _ in range(2):
        conclude([], "x", "app", "json")
        runs.append(json.loads(capsys.readouterr().out)["run"])
    assert runs[0] != runs[1] and [e["run"] for e in events("check")] == runs
