"""USE-16, GOV-07, BIZ-09: what a person approved for a time stops to count on the day they leave, and the settlement lists it."""
from datetime import timedelta

import pytest

from action_verification import out_of_band
from ai_asset_registry import asset_intake
from decision_review import decision_records
from human_approval import reviewers
from incident_response import alert_triage
from inspection_runtime.state_store import db, today
from nonhuman_identity import agent_identities, offboarding
from tool_testing.answers import REASONS
from tool_testing.scenes.nonhuman_identity import bot  # noqa: F401 - fixtures
from tool_testing.people import seed, somebody

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
SPEC = {"id": "refund", "autonomy": "A3", "level": "S2", "reversible": True, "owner": "own", "outcomes": ["批准", "拒绝"], "min_confidence": 0.8, "limits": {"amount": {"min": 0, "max": 200}}, "always_review": ["拒绝"], "group_field": "region"}


def put(result="批准", conf=0.95, amount=50, region="n", model="m1", ev=("订单 1",)):
    return decision_records.submit("refund", "u-1", {"amount": amount, "region": region}, list(ev), result, conf, model, "p1", knowledge=[], provider="vendor")


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("own", "business"), ("ann", "employee")):
        seed(p, p, r, f"010-{p}", "correct horse battery")


PW = "correct horse battery"


@pytest.fixture
def crew(staff):
    for p, r in (("sec2", "security"), ("biz2", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance"), ("desk", "finance"), ("req", "employee"), ("bob", "employee")):
        seed(p, p, r, f"010-{p}", PW)


state = lambda who: {(x["kind"], x["id"]): x["state"] for x in offboarding.items(who)}


def exempted():
    aid, key = bot()
    offboarding.add_task("job", "bot", "ann", "每天")
    offboarding.deactivate("ann", somebody("admin"))
    offboarding.exempt("identity", "bot", "sec", 7, "交接"), offboarding.exempt("task", "job", "sec", 7, "交接")
    return lambda: agent_identities.issue("bot", key, "crm", ["read"])


# ---------- the approver of an exception ----------

def test_an_exception_ends_with_its_approver_and_starts_with_the_next(crew):
    issue = exempted()
    issue(), offboarding.may_run("job")
    assert state("sec") == {("exception", "identity:bot"): "在用", ("exception", "task:job"): "在用"}
    left = offboarding.deactivate("sec", somebody("admin"))
    assert {(x["kind"], x["id"]) for x in left} == {("exception", "identity:bot"), ("exception", "task:job")}
    assert {x["id"] for x in offboarding.unsettled("ann")} == {"bot", "job"}
    with pytest.raises(agent_identities.IdentityError, match="负责人已离开"):
        issue()
    with pytest.raises((offboarding.OffboardingError, agent_identities.IdentityError)):
        offboarding.may_run("job")
    offboarding.exempt("identity", "bot", "sec2", 7, "重新确认")
    issue()
    assert state("sec") == {("exception", "task:job"): "未核销"}
    offboarding.stop("exception", "task:job", somebody(), "不再需要")
    assert offboarding.unsettled("sec") == [] and [x["id"] for x in offboarding.unsettled("ann")] == ["job"]


@pytest.fixture
def accepted(crew):
    aid = asset_intake.add({**CARD, "policy_gateway": False, "owners": {"business": "own", "technical": "ann"}})
    r = asset_intake.accept_risk(aid, "AGT-07", "试点", "人工", "biz", 30)
    asset_intake.sign_risk(r, "sec")
    assert asset_intake.approve(aid, "sec") == "approved"
    return aid, r, agent_identities.create("bot", aid, "ann", {"crm": ["read"]}, "service")


# ---------- the signer of a risk acceptance ----------

@pytest.mark.parametrize("who,next_one", [("biz", "biz2"), ("sec", "sec2")])
def test_a_risk_acceptance_rests_on_people_who_are_here(accepted, who, next_one):
    aid, r, key = accepted
    issue = lambda: agent_identities.issue("bot", key, "crm", ["read"])
    issue()
    assert [x["id"] for x in offboarding.deactivate(who, somebody("admin"))] == [r]
    assert not asset_intake.risk(r)["in_force"] and asset_intake.risk(r)["missing"] and asset_intake.validity(aid).reason == "exception_ended"
    with pytest.raises(agent_identities.IdentityError, match="例外已失效"):
        issue()
    assert who in asset_intake.risk(r)["accepted_by"], "the history stays"
    assert asset_intake.sign_risk(r, next_one) == []
    issue()
    assert offboarding.unsettled(who) == []


def test_the_successor_can_sign_before_the_last_day_so_nothing_stops(accepted):
    aid, r, _ = accepted
    asset_intake.sign_risk(r, "biz2")
    assert offboarding.deactivate("biz", somebody("admin")) == [] and asset_intake.approved(aid)


def test_ending_a_risk_acceptance_opens_its_gap(accepted):
    aid, r, _ = accepted
    offboarding.deactivate("biz", somebody("admin"))
    offboarding.stop("risk", r, somebody(), "改用网关")
    assert offboarding.unsettled("biz") == [] and not asset_intake.approved(aid)


def test_an_acceptance_that_expired_is_not_listed(accepted):
    with db() as c:
        c.execute("UPDATE risks SET expires=?", ((today() - timedelta(1)).isoformat(),))
    assert offboarding.deactivate("biz", somebody("admin")) == []


def test_an_approval_that_is_not_complete_needs_people_who_are_here(crew):
    seed("adm", "adm", "admin", "1", PW)
    aid = asset_intake.add({**CARD, "public": True, "owners": {"business": "own", "technical": "ann"}})
    a = asset_intake.get(aid)
    assert a["level"] == "S3" and asset_intake.approve(aid, "sec") == "review" and asset_intake.approve(aid, "biz") == "review"
    offboarding.deactivate("sec", somebody("admin"))
    assert asset_intake.lapsed_approvals(aid) == ["sec"] and asset_intake.approve(aid, "adm") == "review"
    assert asset_intake.approve(aid, "sec2") == "approved"


# ---------- the reviewer of an open review ----------

@pytest.mark.parametrize("step", ["opened", "judged"])
@pytest.mark.parametrize("settle", ["next reviewer", "dropped"])
def test_an_open_review_does_not_end_by_the_hand_of_somebody_who_left(crew, step, settle):
    decision_records.define(dict(SPEC, autonomy="A2", owner="own"))
    did = put()["id"]
    decision_records.open_case(did, "ann")
    if step == "judged":
        decision_records.own_judgement(did, "ann", "批准")
    assert [(x["kind"], x["id"]) for x in offboarding.deactivate("ann", somebody("admin"))] == [("review", did)]
    with pytest.raises(reviewers.PeopleError):
        decision_records.finish(did, "ann", "批准") if step == "judged" else decision_records.own_judgement(did, "ann", "批准")
    assert decision_records.record(did)["final"] is None
    if settle == "dropped":
        offboarding.stop("review", did, somebody(), "转给另一人")
        with pytest.raises(decision_records.DecisionError, match="先查看证据"):
            decision_records.own_judgement(did, "bob", "批准")
        assert offboarding.unsettled("ann") == []
    decision_records.open_case(did, "bob"), decision_records.own_judgement(did, "bob", "批准"), decision_records.finish(did, "bob", "批准")
    assert decision_records.record(did)["final"] == "批准" and offboarding.unsettled("ann") == []


def test_a_review_of_somebody_who_is_here_is_not_dropped(crew):
    decision_records.define(dict(SPEC, autonomy="A2", owner="own"))
    did = put()["id"]
    decision_records.open_case(did, "bob")
    assert state("bob") == {("review", did): "在用"}
    with pytest.raises(decision_records.DecisionError, match="离职"):
        offboarding.stop("review", did, somebody(), "x")


def test_a_quality_check_that_was_left_open_is_listed(crew):
    decision_records.define(dict(SPEC, owner="own"))
    did = put()["id"]
    decision_records.open_case(did, "ann"), decision_records.own_judgement(did, "ann", "批准")
    assert decision_records.record(did)["state"] == "final" and [x["id"] for x in offboarding.deactivate("ann", somebody("admin"))] == [did]


# ---------- requests that wait for a release, and the right to close alerts alone ----------

@pytest.mark.parametrize("who", ["fin1", "desk"])
def test_a_payment_that_waits_needs_people_who_are_here(crew, monkeypatch, who):
    rid = out_of_band.request("payment", "req", "video", {"payee": "ACME", "account": "A-1", "amount": 10})
    out_of_band.callback(rid, "desk", "phone", "confirmed")
    for p in ("fin1", "fin2")[:out_of_band.needed(out_of_band.status(rid))]:
        out_of_band.approve(rid, p)
    real = out_of_band.time.time
    monkeypatch.setattr(out_of_band.time, "time", lambda: real() + 25 * 3600)
    assert out_of_band.status(rid)["missing"] == []
    assert [(x["kind"], x["id"]) for x in offboarding.deactivate(who, somebody("admin"))] == [("request", rid)]
    with pytest.raises(out_of_band.VerifyError, match="不能放行"):
        out_of_band.release(rid, "fin2")
    if who == "desk":
        out_of_band.callback(rid, "bob", "phone", "confirmed")
    else:
        out_of_band.approve(rid, "fin3")
    assert offboarding.unsettled(who) == [] and out_of_band.release(rid, "fin2")


def test_the_right_to_close_alerts_alone_ends_with_the_person_who_gave_it(crew):
    with db(alert_triage.SCHEMA) as c:
        c.execute("INSERT INTO triage_levels VALUES('UC-01','auto','k','sec',0)")
    assert alert_triage.level_of("UC-01", "k") == "auto"
    assert [(x["kind"], x["id"]) for x in offboarding.deactivate("sec", somebody("admin"))] == [("triage", "UC-01")]
    assert alert_triage.level_of("UC-01", "k") == "suggest" and alert_triage.level_of("UC-01", "other") == "shadow"
    offboarding.stop("triage", "UC-01", somebody(), "重新评估")
    assert offboarding.unsettled("sec") == []


# ---------- the list ----------

def test_the_command_names_who_has_to_confirm(accepted, person):
    offboarding.deactivate("biz", somebody("admin"))
    code, out = person("nonhuman-identity", "offboarding", "list", "biz")
    assert code == 1 and "签署的风险接受" in out and accepted[1] in out and "sign-risk" in out and "未核销 1 项" in out
