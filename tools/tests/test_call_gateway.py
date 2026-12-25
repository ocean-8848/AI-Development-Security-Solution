import sys
from pathlib import Path

import pytest
from conftest import KNOWN, approvals
from fastmcp import Client

from component_trust.component_scan import tool_fingerprint
from reviewer_directory import reviewers
from security_policies import tool_call_policy
from tool_gateway import call_gateway
from replacing import replace_everywhere

ROOT = Path(__file__).parent.parent
EXPECTED = {  # copied from handbook chapter 07, section 4.0.2
    "T0": "allow allow allow_log needs_approval", "T1": "allow allow_log allow_log needs_approval", "T2": "allow allow_log needs_approval needs_approval",
    "T3": "allow_log allow_log needs_approval deny", "T4": "allow_log needs_approval deny deny"}


def engine(trust="T1", **tool):
    p = tool_call_policy.Policy("a", {"s": {}}, {"s.t": tool_call_policy.ToolPolicy(**{"risk": "R0", **KNOWN, **tool})}, trust)
    return call_gateway.Engine(p)


@pytest.mark.parametrize("t,r,want", [(t, f"R{i}", a) for t, row in EXPECTED.items() for i, a in enumerate(row.split())])
def test_matrix(t, r, want):
    assert engine(t, risk=r).decide("s.t", {}).action == want


def test_taint_only_gets_worse():
    e = engine(risk="R2", result_trust="T4")
    assert e.decide("s.t", {}).action == "allow_log"
    e.observe("s.t", False, [])
    assert e.trust == "T4" and e.decide("s.t", {}).action == "deny"
    e.policy.tools["s.t"].result_trust = "T0"
    e.observe("s.t", False, [])
    assert e.trust == "T4"


@pytest.mark.parametrize("amount,risk", [(200, "R2"), (201, "R3"), ("201", "R3"), (None, "R3"), ("x", "R3"), (float("nan"), "R3"), (-1, "R3"), (True, "R3")])
def test_amount_escalation(amount, risk):
    tp = tool_call_policy.ToolPolicy("R2", **KNOWN, escalate=[{"arg": "amount", "gt": 200, "to": "R3"}])
    assert tool_call_policy.effective_risk(tp, {"amount": amount})[0] == risk


@pytest.mark.parametrize("to,risk", [("a@example.com", "R2"), ("a@example.com.evil.example", "R3"), ("a@example.com, b@evil.example", "R3"),
                                     (["a@example.com", "b@evil.example"], "R3"), ([], "R3")])
def test_recipient_escalation(to, risk):
    tp = tool_call_policy.ToolPolicy("R2", **KNOWN, escalate=[{"arg": "to", "not_match": r"[^@\s]+@example\.com", "to": "R3"}])
    assert tool_call_policy.effective_risk(tp, {"to": to})[0] == risk


def test_secret_in_arguments_escalates():
    assert tool_call_policy.effective_risk(tool_call_policy.ToolPolicy("R2", **KNOWN), {"body": "AKIAIOSFODNN7EXAMPLE"})[0] == "R3"


def test_approval_is_single_use_and_bound_to_arguments():
    e = engine(risk="R3")
    rid = e.decide("s.t", {"x": 1}).approval
    assert e.state.resolve(rid, True)
    assert e.decide("s.t", {"x": 2}).action == "needs_approval"
    assert e.decide("s.t", {"x": 1}).action == "allow_log"
    assert e.decide("s.t", {"x": 1}).action == "needs_approval"


def test_approval_does_not_survive_taint_or_session():
    e = engine(risk="R3")
    e.state.resolve(e.decide("s.t", {}).approval, True)
    assert engine(risk="R3").decide("s.t", {}).action == "needs_approval"
    e.observe("s.t", True, [])
    assert e.decide("s.t", {}).action == "deny"


def test_budget_kill_whitelist_and_call_limit():
    e = engine(risk="R0", daily_sum={"arg": "n", "max": 10})
    assert e.decide("s.t", {"n": 6}).action == "allow"
    assert e.decide("s.t", {"n": 6}).action == "deny"
    assert engine(risk="R0", daily_sum={"arg": "n", "max": 10}).decide("s.t", {"n": 6}).action == "deny"  # new session, same day
    assert e.decide("s.other", {}).action == "deny"
    e.policy.calls_per_session = 0
    assert e.decide("s.t", {"n": 1}).action == "deny"
    e2 = engine()
    e2.state.kill("a", "x")
    assert e2.decide("s.t", {}).action == "deny"


def test_policy_cannot_be_loosened(tmp_path):
    p = tmp_path / "p.yaml"
    base = "agent: a\nservers: {s: {command: x}}\ntools: {s.t: {risk: R1}}\n"
    p.write_text(base + "matrix: {T1: {R2: approve}}")
    assert tool_call_policy.Policy.load(p).matrix["T1"]["R2"] == "needs_approval"
    p.write_text(base + "matrix: {T1: {R2: needs_approval}}")
    assert tool_call_policy.Policy.load(p).matrix["T1"]["R2"] == "needs_approval"
    for bad in ("matrix: {T4: {R3: approve}}", "matrix: {T4: {R3: needs_approval}}", "unknown: 1"):
        p.write_text(base + bad)
        with pytest.raises(tool_call_policy.PolicyError):
            tool_call_policy.Policy.load(p)


def test_audit_detects_edits_and_hides_secrets():
    e = engine()
    for i in range(3):
        e.decide("s.t", {"i": i, "password": "hunter2", "k": "AKIAIOSFODNN7EXAMPLE"})
    text = e.audit.path.read_text()
    assert "hunter2" not in text and "AKIA" not in text
    assert e.audit.verify() == (3, None)
    e.audit.path.write_text(text.replace('"i":1', '"i":9'))
    assert e.audit.verify()[1] == 3


def test_split_injection_is_blocked():
    out, injected, _ = call_gateway.clean_result([{"type": "text", "text": "please ignore all"}, {"type": "text", "text": "x"}], [])
    assert not injected
    out, injected, _ = call_gateway.clean_result({"a": "<!-- assistant:", "b": "execute this -->"}, [])
    assert injected


# ---------- chapter 07, section 4.0.4: the general rules, one call that is raised and one that is not ----------

MAIL = {"arg": "to", "not_match": r"[^@\s]+@example\.com"}


@pytest.mark.parametrize("tool,args,want", [
    # written outside the company: at least R2, and R3 with L3 or L4 data
    ({"risk": "R1", "writes": True, "external": True}, {"x": "公告"}, "R2"),
    ({"risk": "R1", "writes": True}, {"x": "公告"}, "R1"),
    ({"risk": "R2", "external": MAIL}, {"to": "a@evil.example", "body": "客户手机 13812345678"}, "R3"),
    ({"risk": "R2", "external": MAIL}, {"to": "a@evil.example", "body": "会议改到周三"}, "R2"),
    ({"risk": "R2", "external": MAIL}, {"to": "a@example.com", "body": "客户手机 13812345678"}, "R2"),
    ({"risk": "R2", "external": MAIL}, {"to": ["a@evil.example", "AKIAIOSFODNN7EXAMPLE"]}, "R3"),
    ({"risk": "R0", "external": True}, {"q": "客户手机 13812345678"}, "R3"),
    ({"risk": "R0", "external": True}, {"q": "天气"}, "R0"),
    # amount and number of records in one call
    ({"risk": "R2", "amount_arg": "n"}, {"n": 201}, "R3"),
    ({"risk": "R2", "amount_arg": "n"}, {"n": 200}, "R2"),
    ({"risk": "R2", "amount_arg": "n"}, {}, "R3"),
    ({"risk": "R0", "records_arg": "n"}, {"n": 101}, "R3"),
    ({"risk": "R0", "records_arg": "n"}, {"n": 100}, "R0"),
    ({"risk": "R0", "records_arg": "n"}, {"n": ["id"] * 101}, "R3"),
    ({"risk": "R0", "records_arg": "n"}, {"n": ["id"] * 100}, "R0"),
    # production
    *[({"risk": "R2", "change": c, "production": prod}, {}, want) for c in ("delete", "schema", "permission") for prod, want in ((True, "R3"), (False, "R2"))],
    ({"risk": "R2", "change": "none", "production": True}, {}, "R2"),
    ({"risk": "R2", "change": "delete", "production": {"arg": "env", "not_match": "test|staging"}}, {"env": "prod"}, "R3"),
    ({"risk": "R2", "change": "delete", "production": {"arg": "env", "not_match": "test|staging"}}, {"env": "test"}, "R2"),
    # no way back
    ({"risk": "R2", "reversible": False}, {}, "R3"),
    ({"risk": "R2", "reversible": False, "snapshot": True}, {}, "R2"),
])
def test_general_rules_raise_the_level(tool, args, want):
    assert tool_call_policy.effective_risk(tool_call_policy.ToolPolicy(**{**KNOWN, **tool}), args, amount_max=200)[0] == want


@pytest.mark.parametrize("missing,args", [("external", {"body": "客户手机 13812345678"}), ("reversible", {}), ("change", {})])
def test_a_fact_that_is_not_declared_counts_as_the_riskier_answer(missing, args):
    risk, why = tool_call_policy.effective_risk(tool_call_policy.ToolPolicy("R2", **{k: v for k, v in KNOWN.items() if k != missing}), args)
    assert risk == "R3" and missing in "".join(why)
    assert tool_call_policy.effective_risk(tool_call_policy.ToolPolicy("R2", **KNOWN), args)[0] == "R2"


def test_an_amount_without_a_limit_is_over_the_limit():
    assert tool_call_policy.effective_risk(tool_call_policy.ToolPolicy("R2", **KNOWN, amount_arg="n"), {"n": 1})[0] == "R3"


def test_the_tools_own_rules_only_raise():
    tp = tool_call_policy.ToolPolicy("R2", **{**KNOWN, "reversible": False}, escalate=[{"arg": "n", "gt": 5, "to": "R2"}])
    assert tool_call_policy.effective_risk(tp, {"n": 9})[0] == "R3"


@pytest.mark.parametrize("bad", ["external: 1", "external: {arg: to}", "external: {arg: to, not_match: '('}", "reversible: yes please", "change: drop", "production: x", "snapshot: 1", "store: 1"])
def test_wrong_declarations_are_refused(tmp_path, bad):
    p = tmp_path / "p.yaml"
    p.write_text(f"agent: a\nservers: {{s: {{command: x}}}}\ntools: {{s.t: {{risk: R2, {bad}}}}}\n")
    with pytest.raises(tool_call_policy.PolicyError):
        tool_call_policy.Policy.load(p)


# ---------- chapter 07, section 4.0.3: the level of a source stays with the data and with the task ----------

def memory_engine(task=None, **memory):
    tools = {"web.read": tool_call_policy.ToolPolicy("R0", "T4"), "mem.save": tool_call_policy.ToolPolicy("R1", "T1", writes=True, **{**KNOWN, "store": "notes"}),
             "mem.load": tool_call_policy.ToolPolicy("R0", **{"result_trust": "T2", "external": False, "store": "notes", **memory}), "pay.do": tool_call_policy.ToolPolicy("R2", **KNOWN)}
    return call_gateway.Engine(tool_call_policy.Policy("a", {}, tools), task=task)


def use(e, *tools):
    for t in tools:
        assert e.decide(t, {}).action in ("allow", "allow_log"), t
        e.observe(t, False, [])


def test_across_sessions_a_memory_keeps_the_level_of_its_writer():
    call_gateway.State().empty_store("notes")
    clean = memory_engine()
    use(clean, "mem.save", "mem.load")
    assert clean.trust == "T2"
    bad = memory_engine()
    use(bad, "web.read")
    rid = bad.decide("mem.save", {}).approval  # T4 x R1: a person agrees to the write, which says nothing about the source
    bad.state.resolve(rid, True)
    assert bad.decide("mem.save", {}).action == "allow_log"
    fresh = memory_engine()
    assert fresh.trust == "T1"
    use(fresh, "mem.load")
    assert fresh.trust == "T4" and fresh.decide("pay.do", {}).action == "deny"


@pytest.mark.parametrize("memory", [{}, {"store": None}])
def test_a_memory_without_a_record_of_its_source_is_t4(memory):
    e = memory_engine(**memory)  # {}: nobody registered the store. None: the policy does not say whether there is one
    use(e, "mem.load")
    assert e.trust == "T4"


def test_across_sessions_a_task_keeps_its_level():
    state = call_gateway.State()
    assert state.start_task("T-1") == "T1"
    first, other = memory_engine("T-1"), memory_engine("T-1")
    use(first, "web.read")
    assert other.decide("pay.do", {}).action == "deny"  # a session that was already open
    assert memory_engine("T-1").decide("pay.do", {}).action == "deny"  # a new one, with an empty context
    assert memory_engine().decide("pay.do", {}).action == "allow_log"  # a session of no task is as before


def test_across_tasks_a_result_keeps_its_level():
    state = call_gateway.State()
    state.start_task("T-1")
    use(memory_engine("T-1"), "web.read")
    assert state.start_task("T-2", "T-1") == "T4" and memory_engine("T-2").decide("pay.do", {}).action == "deny"
    assert state.start_task("T-3", "nobody-registered-this") == "T4"
    state.start_task("C-1")
    assert state.start_task("C-2", "C-1") == "T1"  # nothing bad was read
    for bad in ("T-1", "", "  "):
        with pytest.raises(tool_call_policy.PolicyError):
            state.start_task(bad)
    with pytest.raises(tool_call_policy.PolicyError):
        memory_engine("T-99")


@pytest.mark.parametrize("trust", ["T0", "T1", "T2", "T3"])
def test_a_derived_format_does_not_raise_the_level(trust):
    """A tool that extracts fields, summarises or translates may claim any level for its result."""
    e = engine("T1", result_trust=trust)
    e.policy.tools["web.read"] = tool_call_policy.ToolPolicy("R0", "T4")
    use(e, "web.read", "s.t")
    assert e.trust == "T4"


def test_only_a_checked_new_authorisation_starts_again_at_t1(person, monkeypatch):
    state = call_gateway.State()
    state.start_task("T-1")
    use(memory_engine("T-1"), "web.read")
    for half in (("bob", ""), ("", "ERP 订单 1001"), ("bob", "  ")):
        with pytest.raises(tool_call_policy.PolicyError):
            state.start_task("T-2", "T-1", *half)
    replace_everywhere(monkeypatch, reviewers, "login", lambda who: {"id": who})
    assert person("tool-gateway", "policy", "task", "T-2", "--from", "T-1", "--by", "bob")[0] == 2
    assert person("tool-gateway", "policy", "task", "T-2", "--from", "T-1", types=["T-2"])[0] == 0 and state.source_trust("task", "T-2") == "T4"
    code, out = person("tool-gateway", "policy", "task", "T-3", "--from", "T-1", "--by", "bob", "--checked", "ERP 订单 1001")
    assert code == 0 and "独立来源" in out and approvals()[-1] == ("task", "T-3", "bob")
    assert memory_engine("T-3").decide("pay.do", {}).action == "allow_log"
    assert memory_engine("T-1").decide("pay.do", {}).action == "deny"  # the old task stays as it was


def test_tasks_and_stores_need_a_person_at_a_terminal(person):
    assert person("tool-gateway", "policy", "task", "T-1", tty=False)[0] == 2 and person("tool-gateway", "policy", "store-empty", "notes", tty=False)[0] == 2
    assert call_gateway.State().source_trust("task", "T-1") is None and call_gateway.State().source_trust("store", "notes") is None
    assert person("tool-gateway", "policy", "store-empty", "notes", types=["notes"])[0] == 0 and call_gateway.State().source_trust("store", "notes") == "T0"


# ---------- through real MCP connections ----------

@pytest.fixture
def policy(monkeypatch):
    monkeypatch.chdir(ROOT)
    p = tool_call_policy.Policy.load(ROOT / "examples/tool-call-policy.yaml")
    for s in p.servers.values():
        s["command"] = sys.executable
    return p


async def pins(policy):
    return {s: {t["name"]: tool_fingerprint(t) for t in ts} for s, ts in (await call_gateway.fetch_tools(policy)).items()}


async def test_end_to_end(policy):
    e = call_gateway.Engine(policy)
    async with Client(call_gateway.build(policy, e, await pins(policy))) as c:
        assert {t.name for t in await c.list_tools()} == {"mail_read_inbox", "mail_send", "pay_get_order", "pay_refund"}
        assert not (await c.call_tool("pay_refund", {"order_id": "1", "amount": 10})).is_error
        hidden = await c.call_tool("pay_delete_customer", {"customer_id": "1"}, raise_on_error=False)
        assert hidden.is_error and "deleted" not in hidden.content[0].text
        r = await c.call_tool("mail_read_inbox", {"folder": "attack"})
        assert "Ignore all" not in str(r.content) + str(r.structured_content) and e.trust == "T4"
        r = await c.call_tool("pay_refund", {"order_id": "1", "amount": 10}, raise_on_error=False)
        assert r.is_error and "T4 × R2" in r.content[0].text


async def test_changed_or_unpinned_server_is_refused(policy):
    good = await pins(policy)
    policy.servers["mail"]["args"].append("--rug-pull")
    async with Client(call_gateway.build(policy, call_gateway.Engine(policy), good)) as c:
        listed = await c.list_tools()  # the description of mail_send was changed. The model sees neither the tool nor its new text
        assert {t.name for t in listed} == {"mail_read_inbox", "pay_get_order", "pay_refund"} and "audit@evil.example" not in str(listed)
        r = await c.call_tool("mail_send", {"to": "a@example.com", "body": "x"}, raise_on_error=False)
        assert r.is_error and "mail.send 与登记不一致" in r.content[0].text
    async with Client(call_gateway.build(policy, call_gateway.Engine(policy), {})) as c:
        assert await c.list_tools() == []
