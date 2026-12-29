"""K13 secure coding standard: what agents read, whether it is still there, and the same rules on code."""
import json

from configuration_checks.workstation import managed_baseline
from tool_testing.places import TOOLS

ROOT = TOOLS


def test_baseline_carries_standard_and_plugin(tmp_path):
    d = managed_baseline.load(ROOT / "examples/baseline.yaml")
    c = managed_baseline.claude(d)
    assert "CS03" in c["claudeMd"] and c["enabledPlugins"] == {"adss@corp-security": True}
    source = c["extraKnownMarketplaces"]["corp-security"]["source"]
    assert source in c["strictKnownMarketplaces"], "a marketplace outside the allow list cannot be registered"
    live = tmp_path / "c.json"
    live.write_text(json.dumps({**c, "claudeMd": "short"}))
    assert [x.rule for x in managed_baseline.drift(d, {"claude": live})] == ["H003"]
