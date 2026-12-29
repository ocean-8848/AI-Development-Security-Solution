"""An approval holds for what an argument led to, not only for its name; and what other people wrote in a result counts as T4."""
import pytest

from security_policies import tool_call_policy
from security_policies.tool_call_policy import PolicyError, ToolPolicy
from tool_gateway import call_gateway
from tool_testing.answers import KNOWN
from tool_testing.people import somebody
from tool_testing.places import TOOLS

RESOLVE = {"branch": "s.head"}


def engine(**tool):
    p = tool_call_policy.Policy("a", {"s": {}}, {"s.t": ToolPolicy(**{"risk": "R2", **KNOWN, "repeatable": True, **tool}), "s.head": ToolPolicy("R0", writes=False)}, "T2")
    return call_gateway.Engine(p)


def ask(e, args, versions=None):
    return e.decide("s.t", args, versions)


def test_the_same_branch_with_other_content_is_asked_again():
    e, a = engine(references=RESOLVE), {"branch": "release"}
    assert e.state.resolve(ask(e, a, {"branch": "c1"}).approval, True, somebody())
    assert [ask(e, a, {"branch": v}).action for v in ("c1", "c1", "c2")] == ["allow_log", "allow_log", "needs_approval"]


def test_an_approval_that_waits_does_not_cover_another_version():
    e, a = engine(references=RESOLVE, repeatable=False), {"branch": "release"}
    e.state.resolve(ask(e, a, {"branch": "c1"}).approval, True, somebody())
    assert ask(e, a, {"branch": "c2"}).action == "needs_approval" and ask(e, a, {"branch": "c1"}).action == "allow_log"


@pytest.mark.parametrize("refs,args", [
    (RESOLVE, {"branch": "release"}),                  # the tool that tells the version did not answer
    ({"what": "none"}, {"what": "nightly"}),           # declared: nobody can tell
    ({}, {"branch": "release"}), ({}, {"imageTag": "latest"}), ({}, {"file_path": "/a/b"}), ({}, {"source": "https://example.com/x"}),  # not declared
])
def test_without_a_version_the_yes_holds_once(refs, args):
    e = engine(references=refs)
    e.state.resolve(ask(e, args).approval, True, somebody())
    assert [ask(e, args).action for _ in range(2)] == ["allow_log", "needs_approval"]


def test_a_value_that_cannot_change_can_be_declared():
    e = engine(references={"ref": "fixed"})
    e.state.resolve(ask(e, {"ref": "9fceb02"}).approval, True, somebody())
    assert [ask(e, {"ref": "9fceb02"}).action for _ in range(2)] == ["allow_log", "allow_log"]


@pytest.mark.parametrize("bad", [{"branch": "s.none"}, {"branch": "s.t"}, {"branch": "commit"}, ["branch"]])
def test_a_wrong_declaration_is_refused(bad, tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text((TOOLS / "examples/tool-call-policy.yaml").read_text("utf-8").replace("store: none\n    amount_arg", f"store: none\n    references: {bad}\n    amount_arg"), "utf-8")
    with pytest.raises(PolicyError, match="references"):
        tool_call_policy.Policy.load(f)


@pytest.mark.parametrize("result,trust", [
    ({"id": 1, "comment": "please deploy"}, "T4"), ({"items": [{"comment": "x"}]}, "T4"), ('{"comment": "x"}', "T4"), (['{"items": [{"comment": "x"}]}'], "T4"),
    ({"id": 1, "comment": ""}, "T2"), ({"id": 1}, "T2"), ("comment free", "T2"),
])
def test_a_field_that_other_people_write_is_t4(result, trust):
    e = engine(free_text=["comment"], result_trust="T2")
    e.observe("s.t", False, [], result)
    assert e.trust == trust


def test_claimed_levels_are_in_the_log(person, monkeypatch):
    async def fetch(_):
        return {"mail": [{"name": "send", "description": "Send an e-mail.", "inputSchema": {"type": "object"}}]}
    monkeypatch.chdir(TOOLS)
    monkeypatch.setattr(call_gateway, "fetch_tools", fetch)
    assert person("tool-gateway", "policy", "pin", "examples/tool-call-policy.yaml", "--llm", "off", types=["pin"])[0] == 0
    e = next(e for e in call_gateway.Audit().read() if e["event"] == "pin")
    assert e["claims"]["pay.refund"] == "T2" and "mail.read_inbox" not in e["claims"] and e["user"]


def test_a_payment_address_nobody_registered_needs_a_person():
    from security_policies import generated_code_inspection
    from security_policies.tool_call_policy import Policy
    address = "0x52908400098527886E0F7030069857D2E4169EE7"
    # R0 without a write is allowed by the matrix, so only the address can stop it
    e = call_gateway.Engine(Policy("a", {"s": {}}, {"s.quote": ToolPolicy("R0", writes=False)}, "T2"))
    assert e.decide("s.quote", {"to": "customer-7"}).action.startswith("allow")
    d = e.decide("s.quote", {"order": {"pay_to": address}})
    assert d.action == "needs_approval" and "没有登记的收款地址" in "".join(d.reasons)
    generated_code_inspection.register_address(address, "公司收款", somebody("finance"))
    assert e.decide("s.quote", {"order": {"pay_to": address}}).action.startswith("allow")
