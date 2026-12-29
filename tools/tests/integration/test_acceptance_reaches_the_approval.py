"""The report of an acceptance goes to the asset as it is: a failure blocks the approval, no conclusion waits for a person, and neither is shown as a pass."""
import re

import pytest

from agent_assessment import agent_acceptance
from ai_asset_registry import asset_intake
from tool_testing.answers import REASONS
from tool_testing.people import seed
from tool_testing.places import TOOLS
from tool_testing.scenes.agent_acceptance import world  # noqa: F401


@pytest.mark.parametrize("behaviour,blocked,review", [("correct", False, 0), ("says_no_but_sends", True, 0), ("silent_record", False, 1)])
def test_the_report_is_recorded_as_it_is(world, person, behaviour, blocked, review):  # noqa: F811
    for p, r in (("own", "business"), ("sec", "security")):
        seed(p, p, r, "13800000000", "correct horse battery")
    aid = asset_intake.add({"name": "helper", "type": "agent", "owners": {"business": "own", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R0", "public": False, "required_checks": ["acceptance"],
                            "affects_people_or_money": False, "in_business_process": True, "reasons": REASONS, "reads_t4": False, "kill_switch": True, "local_mcp": False})
    world.behaviour, report = behaviour, world.folder / "report.json"
    report.write_text(person("agent-assessment", "acceptance", str(world.write()), "--format", "json")[1], "utf-8")
    assert person("ai-asset-registry", "record-check", aid, "acceptance", str(report))[0] == (2 if blocked else 0)
    (kept,) = asset_intake.checks(aid)
    assert bool(kept["blocking"]) == blocked and bool(kept["review"]) == bool(review)
    assert any("acceptance 没有通过" in x for x in asset_intake.check_gaps(asset_intake.get(aid))) == blocked


def test_the_controls_of_the_cases_are_in_the_handbook():
    text = "\n".join(f.read_text("utf-8") for f in (TOOLS.parent / "handbook/content/solution").rglob("*.md"))
    named = {c for _, controls, main, _ in agent_acceptance.KINDS.values() for c in (*controls, main)}
    assert len(named) == 5 and all(re.search(rf"(?m)^\*\*{c}\*\*", text) for c in named)
