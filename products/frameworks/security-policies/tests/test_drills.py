"""K07 test requests: do approvers read what they approve?"""
import pytest

from security_policies import tool_call_policy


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
