"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import pytest

from security_policies import tool_call_policy


@pytest.mark.parametrize("tool", ["{risk: R9}", "{risk: R1, result_trust: T7}", "{}"])
def test_agt03_every_tool_needs_a_valid_risk(tmp_path, tool):
    (tmp_path / "p.yaml").write_text(f"agent: a\nservers: {{x: {{command: [x]}}}}\ntools: {{x.y: {tool}}}\n")
    with pytest.raises(tool_call_policy.PolicyError, match="x.y"):
        tool_call_policy.Policy.load(tmp_path / "p.yaml")
