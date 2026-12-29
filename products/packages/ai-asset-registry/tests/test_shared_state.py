"""One state directory, several components and several reasons: what one of them writes must not undo or change what another one relies on."""
import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from tool_testing.answers import REASONS
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
FIND = lambda v: [{"severity": "HIGH", "title": v, "control": "OUT-07"}]


@pytest.fixture
def three():
    for pid, role in (("sec", "security"), ("biz", "business"), ("ciso", "admin"), ("biz2", "business")):
        seed(pid, pid, role, f"010-{pid}", "correct horse battery")


# ---------- a signature is about what was signed ----------

def test_an_approval_does_not_count_for_a_later_check_result(three):
    aid = asset_intake.add(CARD | {"public": True, "required_checks": ["changes"]})
    asset_intake.record_check(aid, "changes", "v1", [])
    assert [asset_intake.approve(aid, p) for p in ("sec", "biz2")] == ["review"] * 2
    asset_intake.record_check(aid, "changes", "v2", [])
    assert asset_intake.approve(aid, "ciso") == "review" and set(asset_intake.lapsed_approvals(aid)) == {"sec", "biz2"}
    assert [asset_intake.approve(aid, p) for p in ("sec", "biz2")] == ["review", "approved"]


def test_a_risk_acceptance_covers_the_result_and_the_card_that_were_signed(three):
    aid = asset_intake.add(CARD)
    asset_intake.record_check(aid, "changes", "v1", FIND("v1"))
    rid = asset_intake.accept_risk(aid, "OUT-07", "v1", "人工复核", "sec", 7)
    asset_intake.sign_risk(rid, "biz")
    assert asset_intake.approve(aid, "sec") == "approved"
    asset_intake.change(aid, model="new")
    asset_intake.record_check(aid, "changes", "v2", FIND("v2"))
    with pytest.raises(asset_intake.AssetError, match="v2"):
        asset_intake.approve(aid, "sec")
    assert asset_intake.sign_risk(rid, "biz") and asset_intake.sign_risk(rid, "sec") == []
    assert asset_intake.approve(aid, "sec") == "approved"


def test_a_card_gap_that_was_accepted_needs_a_new_signature_after_the_card_changed(three):
    aid = asset_intake.add(CARD | {"policy_gateway": False})
    rid = asset_intake.accept_risk(aid, "AGT-07", "试点", "人工复核", "biz", 30)
    asset_intake.sign_risk(rid, "sec")
    assert asset_intake.approve(aid, "sec") == "approved"
    asset_intake.change(aid, model="new")
    with pytest.raises(asset_intake.AssetError, match="AGT-07"):
        asset_intake.approve(aid, "sec")


def test_nobody_approves_what_changed_after_it_was_shown(three):
    aid = asset_intake.add(CARD)
    shown = asset_intake.basis(aid)
    asset_intake.change(aid, model="new")
    with pytest.raises(asset_intake.AssetError, match="重新查看"):
        asset_intake.approve(aid, "sec", shown)
