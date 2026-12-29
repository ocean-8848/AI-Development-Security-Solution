"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from tool_testing.answers import REASONS
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("rev", "reviewer"), ("help", "helpdesk"), ("sec2", "security")):
        seed(pid, pid, role, f"010-{pid}", PW)


@pytest.mark.parametrize("owners", [{}, {"business": "biz"}, {"technical": "dev"}])
def test_gov02_an_asset_needs_both_owners(owners):
    with pytest.raises(asset_intake.AssetError, match="GOV-02"):
        asset_intake.add({**CARD, "owners": owners})


def test_gov07_a_risk_acceptance_has_a_longest_term(staff):
    aid = asset_intake.add(CARD)
    for days in (0, 366):
        with pytest.raises(asset_intake.AssetError, match="365"):
            asset_intake.accept_risk(aid, "AGT-07", "x", "y", "sec", days)
