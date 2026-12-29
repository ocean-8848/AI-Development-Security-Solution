"""What one component hands to the next: the object of an alert, the approval of an asset, the identity of an agent, the facts of a level."""
import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from tool_testing.answers import REASONS
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("rev", "reviewer")):
        seed(p, p, r, f"010-{p}", "correct horse battery")


# ---------- T03 → K01 → K06: the limit of the vendor assessment ----------

def test_a_card_above_the_vendor_limit_is_not_approved(staff):
    aid = asset_intake.add({**CARD, "max_data_level": "L3", "vendor_max_data_level": "L2"})
    with pytest.raises(asset_intake.AssetError, match="供应商评估只允许 L2"):
        asset_intake.approve(aid, "sec")
    with pytest.raises(asset_intake.AssetError, match="vendor_max_data_level"):
        asset_intake.add({**CARD, "vendor_max_data_level": "高"})


# ---------- K24 → K01: the same facts, the same level. check.mjs compares the same samples with the page ----------

@pytest.mark.parametrize("answer", [None, "待确认", ""])
def test_an_empty_answer_is_the_worst_answer(answer):
    low = {"max_data_level": "L2", "max_operation_level": "R0", "exposure": "internal", "affects_people_or_money": False, "in_business_process": False, "reasons": REASONS}
    assert asset_intake.grade(low)[0] == "S1" and asset_intake.grade({**low, "in_business_process": answer})[0] == "S2"
    assert asset_intake.grade({**low, "affects_people_or_money": answer})[0] == asset_intake.grade({**low, "exposure": answer})[0] == "S3"
