"""Incidents in which every check was green: an audit that did not finish, samples that the model has seen, a promise that the process does not keep, a backup that fails together with the first model."""
import pytest

from decision_review import decision_records
from human_approval import reviewers
from tool_testing.people import seed

PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("sec2", "security"), ("own", "business"), ("bob", "reviewer"), ("cat", "reviewer"), ("emp", "employee"), ("req", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance")):
        seed(pid, pid, role, "13800000000", PW)


SPEC = {"id": "claims", "autonomy": "A3", "level": "S2", "reversible": True, "owner": "own", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8}


def submit():
    return decision_records.submit("claims", "u", {"amount": 5}, ["单据"], "批准", 0.95, "m1", "p1", knowledge=[], provider="v")["id"]


def look(did, who):
    decision_records.open_case(did, who), decision_records.own_judgement(did, who, "批准"), decision_records.finish(did, who, "批准")


# ---------- BIZ-01, BIZ-11, BIZ-12: "a person reviews every result before it takes effect" ----------

def test_biz01_a_promise_to_review_everything_does_not_allow_sampling(staff):
    with pytest.raises(decision_records.DecisionError, match="BIZ-01"):
        decision_records.define({**SPEC, "review_promise": "every"})
    with pytest.raises(decision_records.DecisionError, match="review_promise"):
        decision_records.define({**SPEC, "review_promise": "sometimes"})
    decision_records.define({**SPEC, "autonomy": "A2", "review_promise": "every"})


def test_biz12_a_later_sample_does_not_prove_a_review_before_the_effect(staff, monkeypatch, person):
    decision_records.define(SPEC)
    assert person("decision-review", "promise", "claims")[0] == 1  # nobody wrote down what the company promises
    ids = [submit() for _ in range(100)]
    for d in ids[:5]:
        look(d, "bob")  # quality check after the effect: exactly the A3 rate
    decision_records.define({**SPEC, "autonomy": "A2", "review_promise": "every"})
    first = submit()
    look(first, "bob")  # before the effect
    look(first, "cat")
    assert decision_records.unreviewed("claims") == sorted(ids)
    code, out = person("decision-review", "promise", "claims")
    assert code == 1 and "100" in out
    decision_records.define({**SPEC, "review_promise": "sampled"})
    assert person("decision-review", "promise", "claims")[0] == 0


def test_biz11_the_record_shows_who_reviewed_before_the_effect(staff):
    decision_records.define({**SPEC, "autonomy": "A2", "review_promise": "every"})
    d = submit()
    look(d, "bob")
    r = decision_records.record(d)
    assert r["reviews"][0]["person"] == "bob" and r["reviews"][0]["at"] <= r["effective"]
