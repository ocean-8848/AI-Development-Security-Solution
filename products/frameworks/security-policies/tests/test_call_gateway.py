import pytest

from security_policies import tool_call_policy
from tool_testing.answers import KNOWN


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


MAIL = {"arg": "to", "not_match": r"[^@\s]+@example\.com"}


# ---------- chapter 07, section 4.0.4: the general rules, one call that is raised and one that is not ----------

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
