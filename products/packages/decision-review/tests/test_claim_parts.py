"""More guards for the controls that a product page lists under 完全做到的控制. A guard that only sees the whole function disappear misses the loss of a part:
a field that is asked for and not stored, a rule that holds in one of two places. Every test here failed when one such part was taken out."""
import pytest

from decision_review import decision_records
from tool_testing.scenes.human_approval import staff  # noqa: F401 - fixtures

SCENE = {"id": "refund", "autonomy": "A2", "level": "S2", "reversible": True, "owner": "biz2", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8}


def _case(ai="批准", evidence=("订单 1 已签收",)):
    decision_records.define(SCENE)
    return decision_records.submit("refund", "u-1", {"amount": 50}, list(evidence), ai, 0.9, "m1", "p1", knowledge=[], provider="vendor")["id"]


# ---------- K18 ----------

@pytest.mark.parametrize("evidence", [("订单 1 已签收",), ("订单 1 已签收", "照片：外包装破损")])
def test_biz09_the_first_screen_is_the_evidence_itself(staff, evidence):
    d = _case("拒绝", evidence)
    seen = decision_records.open_case(d, "bob")
    assert seen["evidence"] == list(evidence) and seen["input"] == {"amount": 50}
    assert set(seen) == {"id", "scenario", "subject", "input", "evidence", "outcomes"}  # nothing that tells the conclusion
    assert decision_records.own_judgement(d, "bob", "批准")["ai_result"] == "拒绝"  # it comes after the own judgement


@pytest.mark.parametrize("autonomy", ["A2", "A3"])
def test_biz10_the_switch_works_for_both_and_in_both_directions(staff, autonomy):
    decision_records.define({**SCENE, "autonomy": autonomy})
    put = lambda: decision_records.submit("refund", "u", {}, ["订单"], "批准", 0.99, "m1", "p1", knowledge=[], provider="v")
    before = put()
    decision_records.switch("refund", False, "biz2", "错误率上升")
    off = put()
    assert off["route"] == "review" and off["final"] is None and "熔断开关已启用" in off["reasons"]
    decision_records.switch("refund", True, "biz2", "已修复")
    assert (put()["route"], put()["reasons"]) == (before["route"], before["reasons"]) and before["route"] == {"A2": "review", "A3": "auto"}[autonomy]


@pytest.mark.parametrize("evidence", [None, [], "", " ", [""], [" ", "\n"], ["　"], [None]])
def test_out13_a_source_without_words_is_no_source(staff, evidence):
    decision_records.define({**SCENE, "autonomy": "A3"})
    r = decision_records.submit("refund", "u", {}, evidence, "批准", 0.99, "m1", "p1", knowledge=[], provider="v")
    assert r["route"] == "review" and "没有依据" in r["reasons"]
