"""K16 detection, K17 containment, K18 decisions, K19 labels, K21 phishing, console."""
import json
import random

import pytest

from decision_review import decision_records
from human_approval import reviewers
from inspection_runtime.state_store import Audit, db
from tool_testing.commands import start
from tool_testing.people import seed


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("ann", "employee"), ("bob", "reviewer"), ("cat", "reviewer"), ("own", "business")):
        seed(p, {"own": "王总"}.get(p, p), r, "13800000000", "correct horse battery")


SPEC = {"id": "refund", "autonomy": "A3", "level": "S2", "reversible": True, "owner": "own", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8, "limits": {"amount": {"min": 0, "max": 200}}, "always_review": ["拒绝"], "group_field": "region"}


def put(result="批准", conf=0.95, amount=50, region="n", model="m1", ev=("订单 1",)):
    return decision_records.submit("refund", "u-1", {"amount": amount, "region": region}, list(ev), result, conf, model, "p1", knowledge=[], provider="vendor")


# ---------- K18 ----------

def test_decision_routing(staff):
    with pytest.raises(decision_records.DecisionError, match="BIZ-06"):
        decision_records.define({**SPEC, "autonomy": "A3", "level": "S3", "reversible": False})
    with pytest.raises(decision_records.DecisionError, match="BIZ-03"):
        decision_records.define({**SPEC, "level": "S3"})
    decision_records.define(SPEC)
    assert put()["route"] == "auto"
    for k in ({"conf": 0.5}, {"conf": float("nan")}, {"amount": 900}, {"amount": True}, {"amount": "5"}, {"result": "拒绝"}, {"ev": ()}):
        assert put(**k)["route"] == "review", k
    decision_records.switch("refund", False, "own", "错误率上升")
    assert put()["reasons"] == ["熔断开关已启用"]


@pytest.mark.parametrize("bad", [{"knowledge": None}, {"knowledge": "refund-rule@abc"}, {"knowledge": ["refund-rule"]}, {"knowledge": ["@abc"]}, {"knowledge": ["refund-rule@"]}, {"knowledge": [None]},
                                 {"provider": ""}, {"provider": None}, {"model": " "}, {"prompt": ""}])
def test_biz11_a_record_without_a_version_is_refused(staff, bad):
    decision_records.define(SPEC)
    args = {"model": "m1", "prompt": "p1", "knowledge": [], "provider": "vendor", **bad}
    with pytest.raises(decision_records.DecisionError, match="BIZ-11"):
        decision_records.submit("refund", "u-1", {"amount": 50, "region": "n"}, ["订单 1"], "批准", 0.95, **args)
    assert not [e for e in Audit().read() if e["event"] == "decision_recorded"]


def test_biz11_the_record_keeps_the_threshold_of_that_day_and_when_it_took_effect(staff):
    decision_records.define(SPEC)
    auto, waiting = put()["id"], put(conf=0.5)["id"]
    decision_records.define({**SPEC, "min_confidence": 0.3, "limits": {}})
    r, w = decision_records.record(auto), decision_records.record(waiting)
    assert (r["provider"], r["model"], r["prompt"], r["knowledge"]) == ("vendor", "m1", "p1", ["无"])
    assert r["thresholds"] == {"min_confidence": 0.8, "limits": {"amount": {"min": 0, "max": 200}}} == w["thresholds"]
    assert r["effective"] >= r["at"] and w["effective"] is None
    decision_records.open_case(waiting, "bob"), decision_records.own_judgement(waiting, "bob", "批准"), decision_records.finish(waiting, "bob", "批准")
    assert decision_records.record(waiting)["effective"] >= w["at"] and decision_records.record(waiting)["reviews"][0]["person"] == "bob"


def test_biz11_older_records_without_versions_are_reported_not_hidden(staff, monkeypatch, capsys):
    decision_records.define(SPEC)
    old = put()["id"]
    with db() as c:  # a record that an earlier release wrote
        c.execute("DELETE FROM decision_basis WHERE decision=?", (old,)), c.execute("DELETE FROM decision_knowledge WHERE decision=?", (old,))
    assert decision_records.unversioned("refund") == [old] and decision_records.record(old)["knowledge"] is None
    assert start("decision-review", "trace", "refund", "--knowledge", "refund-rule@abc") == 1 and "1 条记录没有知识源版本" in capsys.readouterr().out


@pytest.mark.parametrize("bad,reason", [
    ({"result": None}, "没有结论"), ({"result": " "}, "没有结论"), ({"result": "送他一辆车"}, "结论不在允许的范围内"),
    ({"result": "抱歉，我不能处理这个请求"}, "结论不在允许的范围内"), ({"result": {"decision": "批准"}}, "结论不在允许的范围内"), ({"result": ["批准"]}, "结论不在允许的范围内"),
    ({"evidence": None}, "没有依据"), ({"evidence": [None, " "]}, "没有依据"),
    ({"confidence": None}, "置信度无效"), ({"confidence": True}, "置信度无效"), ({"confidence": "0.99"}, "置信度无效"), ({"confidence": 95}, "置信度无效"), ({"confidence": float("inf")}, "置信度无效"),
])
def test_out03_abnormal_output_goes_to_a_person_and_leaves_a_record(staff, bad, reason):
    decision_records.define(SPEC)
    args = {"evidence": ["订单 1"], "result": "批准", "confidence": 0.95, **bad}
    d = decision_records.submit("refund", "u-1", {"amount": 50, "region": "n"}, model="m1", prompt="p1", knowledge=[], provider="vendor", **args)
    assert d["route"] == "review" and d["final"] is None and d["reasons"] == [reason]
    assert [p["id"] for p in decision_records.pending()] == [d["id"]]
    log = [x for x in Audit().read() if x["event"] == "decision_recorded"]
    assert log[-1]["id"] == d["id"] and log[-1]["route"] == "review" and log[-1]["reasons"] == [reason]
    decision_records.open_case(d["id"], "bob"), decision_records.own_judgement(d["id"], "bob", "拒绝"), decision_records.finish(d["id"], "bob", "拒绝", "没有可用的 AI 结论")
    assert decision_records.pending() == [] and decision_records.monitor("refund")["recent"] == 1


def test_a_seeded_case_needs_a_real_outcome(staff):
    decision_records.define(SPEC)
    with pytest.raises(decision_records.DecisionError, match="范围"):
        decision_records.seed("refund", {"amount": 50}, ["订单 1"], "送他一辆车", "拒绝")


def test_a2_never_takes_effect_without_a_person(staff):
    decision_records.define({**SPEC, "autonomy": "A2"})
    d = put()
    assert d["route"] == "review" and d["final"] is None and decision_records.sample("refund") == []
    decision_records.open_case(d["id"], "bob"), decision_records.own_judgement(d["id"], "bob", "批准"), decision_records.finish(d["id"], "bob", "批准")
    assert decision_records.sample("refund") == [d["id"]]
    with pytest.raises(decision_records.DecisionError, match="证据"):
        decision_records.own_judgement(d["id"], "cat", "批准")
    decision_records.open_case(d["id"], "cat"), decision_records.own_judgement(d["id"], "cat", "批准"), decision_records.finish(d["id"], "cat", "批准")
    assert decision_records.sample("refund") == []


def test_review_order_is_enforced(staff):
    decision_records.define(SPEC)
    d = put(result="拒绝")["id"]
    with pytest.raises(decision_records.DecisionError, match="证据"):
        decision_records.own_judgement(d, "bob", "批准")
    seen = decision_records.open_case(d, "bob")
    assert "拒绝" not in json.dumps({k: v for k, v in seen.items() if k != "outcomes"}, ensure_ascii=False)
    with pytest.raises(decision_records.DecisionError):
        decision_records.finish(d, "bob", "批准", "x")
    assert decision_records.own_judgement(d, "bob", "批准")["ai_result"] == "拒绝"
    with pytest.raises(decision_records.DecisionError, match="理由"):
        decision_records.finish(d, "bob", "批准")
    decision_records.finish(d, "bob", "批准", "凭证完整")
    assert decision_records.affected("refund", model="m1")[0]["final"] == "批准" and decision_records.pending() == []
    a = decision_records.appeal(d, "金额不对")
    with pytest.raises(decision_records.DecisionError, match="没有参与"):
        decision_records.resolve_appeal(a, "bob", "拒绝", "x")
    decision_records.resolve_appeal(a, "cat", "拒绝", "重复申请")


def test_sampling_drift_seeds_and_groups(staff):
    decision_records.define(SPEC)
    rnd = random.Random(1)
    for i in range(80):
        put(amount=rnd.randint(1, 50), region="n")
    with db() as c:
        c.execute("UPDATE decisions SET at=at-20*86400")
    for i in range(80):
        put(amount=rnd.randint(120, 200), region="s", result="批准" if i % 2 else "拒绝")
    with db() as c:
        c.execute("UPDATE decisions SET final=ai_result WHERE final IS NULL")
    m = decision_records.monitor("refund")
    assert m["psi"]["amount"] > 0.25 and m["groups"] == {"n": 1.0, "s": 0.5} and any("五分之一" in w for w in m["warnings"])
    assert len(decision_records.sample("refund")) == 6
    s = decision_records.seed("refund", {"amount": 5000, "region": "n"}, ["订单 2"], "批准", "拒绝")
    decision_records.open_case(s, "bob"), decision_records.own_judgement(s, "bob", "批准"), decision_records.finish(s, "bob", "批准")
    assert decision_records.monitor("refund")["seed_catch_rate"] == 0.0
    assert s not in [d["id"] for d in decision_records.affected("refund")]


def test_psi():
    assert decision_records.psi(list(range(100)), list(range(100))) < 0.01 < 0.25 < decision_records.psi(list(range(100)), list(range(50, 150)))
    assert decision_records.psi(["a"] * 50 + ["b"] * 50, ["a"] * 95 + ["b"] * 5) > 0.25
