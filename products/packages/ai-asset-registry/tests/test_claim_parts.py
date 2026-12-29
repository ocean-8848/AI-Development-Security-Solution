"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
from datetime import timedelta

import pytest

from ai_asset_registry import asset_intake
from inspection_runtime.state_store import db, today
from tool_testing.answers import REASONS
from tool_testing.scenes.human_approval import staff  # noqa: F401 - fixtures

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
GOOD = {"business": "biz2", "technical": "dev"}
EMPTY = ["", " ", "\t\n", "　", None, 0, [], ["biz2"], {}, True]


# ---------- K01 ----------

@pytest.mark.parametrize("which", ["business", "technical"])
@pytest.mark.parametrize("value", EMPTY)
def test_gov02_an_owner_without_a_name_is_no_owner(which, value):
    with pytest.raises(asset_intake.AssetError, match="GOV-02"):
        asset_intake.add({**CARD, "owners": {**GOOD, which: value}})
    assert asset_intake.listing() == []


@pytest.mark.parametrize("owners", [{}, None, [], "biz2", {"business": "biz2"}, {"technical": "dev"}, {**GOOD, "business": " "}, {**GOOD, "technical": ""}])
def test_gov02_a_registered_asset_keeps_both_owners(owners):
    aid = asset_intake.add({**CARD, "owners": GOOD})
    with pytest.raises(asset_intake.AssetError, match="GOV-02"):
        asset_intake.change(aid, owners=owners)
    assert asset_intake.get(aid)["card"]["owners"] == GOOD
    asset_intake.change(aid, owners={**GOOD, "technical": "eve"})
    assert asset_intake.get(aid)["card"]["owners"]["technical"] == "eve"


CALM = {"max_data_level": "L1", "max_operation_level": "R0", "exposure": "internal", "affects_people_or_money": False, "in_business_process": False,
        "reasons": {"exposure": "只有内网", "affects_people_or_money": "只写摘要", "in_business_process": "试验"}}


@pytest.mark.parametrize("change,level", [
    ({}, "S1"), ({"max_data_level": "L2"}, "S1"), ({"max_data_level": "L3"}, "S2"), ({"max_data_level": "L4"}, "S3"), ({"max_operation_level": "R1"}, "S1"), ({"max_operation_level": "R2"}, "S2"),
    ({"max_operation_level": "R3"}, "S3"), ({"in_business_process": True}, "S2"), ({"affects_people_or_money": True}, "S3"), ({"exposure": "public"}, "S3"), ({"reasons": {}}, "S3")])
def test_gov03_every_condition_of_the_level_counts_alone(change, level):
    assert asset_intake.grade({**CALM, **change})[0] == level


def test_gov01_an_asset_is_listed_in_every_state(staff):
    ids = [asset_intake.add({**CARD, "name": n}) for n in ("new", "ok", "stopped", "gone")]
    asset_intake.approve(ids[1], "sec")
    asset_intake.set_state(ids[2], "suspended", "sec"), asset_intake.set_state(ids[3], "retired", "sec")
    assert {a["id"]: a["state"] for a in asset_intake.listing()} == dict(zip(ids, ("review", "approved", "suspended", "retired")))


def test_gov07_the_record_that_is_stored_has_every_part(staff):
    aid = asset_intake.add(CARD)
    rid = asset_intake.accept_risk(aid, "AGT-07", "理由甲：供应商下月修复", "补偿乙：每天人工抽查", "biz2", 90)
    with db() as c:  # what is in the file, not what the call returned
        r = dict(c.execute("SELECT * FROM risks WHERE id=?", (rid,)).fetchone())
    assert (r["asset"], r["control"], r["text"], r["compensating"], r["accepted_by"], r["expires"], r["state"]) == \
        (aid, "AGT-07", "理由甲：供应商下月修复", "补偿乙：每天人工抽查", "biz2", (today() + timedelta(90)).isoformat(), "open")
    asset_intake.sign_risk(rid, "sec")
    assert asset_intake.risk(rid)["accepted_by"] == "biz2、sec" and [s["person"] for s in asset_intake.risk(rid)["signatures"]] == ["biz2", "sec"]


@pytest.mark.parametrize("text,compensating", [("", "每天抽查"), (" \n", "每天抽查"), ("下月修复", ""), ("下月修复", "　")])
def test_gov07_a_record_without_a_reason_or_a_measure_is_refused(staff, text, compensating):
    aid = asset_intake.add(CARD)
    with pytest.raises(asset_intake.AssetError, match="理由和补偿控制"):
        asset_intake.accept_risk(aid, "AGT-07", text, compensating, "sec", 30)
    assert asset_intake.get(aid)["risks"] == []
