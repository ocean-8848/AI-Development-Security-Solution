"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
from datetime import date, timedelta

import pytest

from ai_asset_registry import asset_intake
from inspection_runtime.state_store import db, today
from tool_testing.answers import REASONS
from tool_testing.scenes.human_approval import staff  # noqa: F401 - fixtures

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
LEVEL = {"S1": {"max_data_level": "L2", "max_operation_level": "R1", "in_business_process": False}, "S2": {}, "S3": {"max_data_level": "L4"}}


# ---------- K01 ----------

def test_gov01_every_kind_of_asset_is_in_the_inventory():
    kinds = ["saas", "model", "app", "agent", "plugin", "kb", "prompt", "devtool", "dataset"]
    ids = [asset_intake.add({**CARD, "type": k, "name": f"one {k}"}) for k in kinds]
    got = asset_intake.listing()
    assert sorted(asset_intake.TYPES) == sorted(kinds) and sorted((a["id"], a["type"], a["name"]) for a in got) == sorted((i, k, f"one {k}") for i, k in zip(ids, kinds))
    with pytest.raises(asset_intake.AssetError, match="type"):
        asset_intake.add({**CARD, "type": "gadget"})


@pytest.mark.parametrize("level,days,signers", [("S1", 365, ["sec"]), ("S2", 182, ["sec"]), ("S3", 91, ["sec", "biz2", "ciso"])])
def test_gov11_the_next_review_follows_the_level(staff, level, days, signers):
    aid = asset_intake.add({**CARD, **LEVEL[level]})
    states = [asset_intake.approve(aid, p) for p in signers]
    a = asset_intake.get(aid)
    assert a["level"] == level and states[-1] == "approved" and date.fromisoformat(a["next_review"]) - today() == timedelta(days)
    with db() as c:
        c.execute("UPDATE assets SET next_review=?", ((today() - timedelta(1)).isoformat(),))
    assert asset_intake.validity(aid).reason == "review_due"


@pytest.mark.parametrize("kind", ["app", "agent"])
def test_app01_an_application_without_a_way_to_stop_it_is_not_approved(staff, kind):
    aid = asset_intake.add({**CARD, "type": kind, "kill_switch": ""})
    with pytest.raises(asset_intake.AssetError, match="DET-02"):
        asset_intake.approve(aid, "sec")
    assert not asset_intake.approved(aid)
    asset_intake.change(aid, kill_switch="tool-gateway policy kill")
    assert asset_intake.approve(aid, "sec") == "approved"
