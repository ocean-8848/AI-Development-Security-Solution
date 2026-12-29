"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
import pytest

from decision_review import decision_records
from inspection_runtime.state_store import db
from tool_testing.scenes.human_approval import staff  # noqa: F401 - fixtures

SCENE = {"id": "refund", "autonomy": "A2", "level": "S2", "reversible": True, "owner": "biz2", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8}


def _case(ai="批准", evidence=("订单 1 已签收",)):
    decision_records.define(SCENE)
    return decision_records.submit("refund", "u-1", {"amount": 50}, list(evidence), ai, 0.9, "m1", "p1", knowledge=[], provider="vendor")["id"]


# ---------- K18 ----------

@pytest.mark.parametrize("ai,own,final", [("批准", "拒绝", "批准"), ("批准", "批准", "拒绝")])
def test_biz09_a_change_of_mind_needs_a_reason_and_the_record_keeps_it(staff, ai, own, final):
    d = _case(ai)
    decision_records.open_case(d, "bob"), decision_records.own_judgement(d, "bob", own)
    with pytest.raises(decision_records.DecisionError, match="理由"):
        decision_records.finish(d, "bob", final, " ")
    assert decision_records.record(d)["final"] is None
    decision_records.finish(d, "bob", final, "凭证与订单不符")
    r = decision_records.record(d)["reviews"][0]
    assert (r["own"], r["final"], r["reason"]) == (own, final, "凭证与订单不符")


def test_out13_the_reviewer_sees_the_evidence_but_not_the_conclusion(staff):
    seen = decision_records.open_case(_case("拒绝"), "bob")
    assert seen["evidence"] == ["订单 1 已签收"] and seen["input"] == {"amount": 50} and not {"ai_result", "confidence"} & set(seen)


@pytest.mark.parametrize("autonomy,n,drawn", [("A2", 100, 2), ("A2", 101, 3), ("A3", 100, 5), ("A3", 101, 6)])
def test_biz12_the_sample_has_the_size_of_the_control(staff, autonomy, n, drawn):
    decision_records.define({**SCENE, "autonomy": autonomy})
    for _ in range(n):
        decision_records.submit("refund", "u", {}, ["订单"], "批准", 0.9, "m1", "p1", knowledge=[], provider="v")
    with db() as c:
        c.execute("UPDATE decisions SET state='final', final=ai_result")
    assert len(decision_records.sample("refund")) == drawn
