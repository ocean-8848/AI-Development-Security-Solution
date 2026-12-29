"""What one component hands to the next: the object of an alert, the approval of an asset, the identity of an agent, the facts of a level."""
import json
from datetime import timedelta

import pytest

from ai_asset_registry import asset_intake
from content_protection import data_classification
from inspection_runtime.state_store import db, today
from tool_testing.answers import REASONS
from tool_testing.scenes.model_gateway import gw, judgements, model  # noqa: F401 - fixtures

DOC = "北极星项目计划在明年第三季度收购蓝湾科技，交易对价为十二亿元，其中现金占比百分之四十，其余以增发股份支付。尽职调查由外部律所完成，预计在五月底之前提交最终报告，董事会随后表决。"
CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
PAST = (today() - timedelta(1)).isoformat()


# ---------- K01 → K12, K06: one judgement on an approval ----------

def test_a_late_review_ends_the_approval_everywhere(gw, model):
    with db() as c:
        c.execute("UPDATE assets SET next_review=? WHERE id=?", (PAST, model))
    assert judgements(gw, model) == ("review_due", False, False)


def test_an_old_exception_does_not_stop_an_asset_that_fixed_the_gap(gw, model):
    asset_intake.change(model, policy_gateway=True)
    assert judgements(gw, model) == ("not_approved", False, False)
    asset_intake.approve(model, "sec")
    with db() as c:
        c.execute("UPDATE risks SET expires=?", (PAST,))
    assert judgements(gw, model) == ("valid", True, True)


# ---------- T03 → K01 → K06: the limit of the vendor assessment ----------

@pytest.mark.parametrize("card,ok", [({"max_data_level": "L3"}, True), ({"max_data_level": "L2"}, False), ({"max_data_level": "L2", "vendor_max_data_level": "L2"}, False)])
def test_the_gateway_uses_the_stricter_of_its_own_and_the_card_limit(gw, model, card, ok):
    data_classification.register_text("north-star", DOC, "L3")
    with db() as c:  # the configuration allows L3, so the card alone decides
        c.execute("UPDATE assets SET card=? WHERE id=?", (json.dumps({**asset_intake.get(model)["card"], "policy_gateway": True, **card}), model))
    assert gw("你好", model="only").status_code == 200  # the approval itself is valid
    n = len(gw.calls)
    assert gw(DOC, model="only").status_code == (200 if ok else 403) and len(gw.calls) == n + ok


def test_no_signature_lifts_the_limit_of_the_vendor(gw, model):
    """T01 section 8: above the limit the answer is no, or a new assessment of the vendor. Also when an older version let people sign for it."""
    with pytest.raises(asset_intake.AssetError, match="重新评估供应商"):
        asset_intake.accept_risk(asset_intake.add({**CARD, "name": "x", "vendor_max_data_level": "L2"}), "MDL-03", "x", "y", "biz", 7)
    with db() as c:
        c.execute("UPDATE assets SET card=? WHERE id=?", (json.dumps({**asset_intake.get(model)["card"], "policy_gateway": True, "vendor_max_data_level": "L2"}), model))
        c.execute("INSERT INTO risks VALUES('RA-x',?,'acceptance','MDL-03','x','y','biz','2999-01-01','open')", (model,))
        c.executemany("INSERT INTO risk_signatures VALUES('RA-x',?,?,0)", [("biz", "business"), ("sec", "security")])
    assert judgements(gw, model) == ("exception_ended", False, False)
    with pytest.raises(asset_intake.AssetError, match="供应商评估只允许 L2"):
        asset_intake.approve(model, "sec")
    asset_intake.change(model, vendor_max_data_level="L3")  # the new assessment
    assert asset_intake.approve(model, "sec") == "approved" and judgements(gw, model) == ("valid", True, True)
