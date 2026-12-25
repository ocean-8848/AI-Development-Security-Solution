"""USE-16, GOV-07, BIZ-09: what a person approved for a time stops to count on the day they leave, and the settlement lists it."""
from datetime import timedelta

import pytest
from test_governance import CARD
from test_operations import SPEC, put
from test_stop_effect import bot, staff  # noqa: F401 - fixture

from adss import assets, decision, identity, offboarding, people, triage, verify
from adss.store import db, today

PW = "correct horse battery"


@pytest.fixture
def crew(staff):
    for p, r in (("sec2", "security"), ("biz2", "business"), ("fin1", "finance"), ("fin2", "finance"), ("fin3", "finance"), ("desk", "finance"), ("req", "employee"), ("bob", "employee")):
        people.add(p, p, r, f"010-{p}", PW)


state = lambda who: {(x["kind"], x["id"]): x["state"] for x in offboarding.items(who)}


# ---------- the approver of an exception ----------

def exempted():
    aid, key = bot()
    offboarding.add_task("job", "bot", "ann", "每天")
    offboarding.deactivate("ann")
    offboarding.exempt("identity", "bot", "sec", 7, "交接"), offboarding.exempt("task", "job", "sec", 7, "交接")
    return lambda: identity.issue("bot", key, "crm", ["read"])


def test_an_exception_ends_with_its_approver_and_starts_with_the_next(crew):
    issue = exempted()
    issue(), offboarding.may_run("job")
    assert state("sec") == {("exception", "identity:bot"): "在用", ("exception", "task:job"): "在用"}
    left = offboarding.deactivate("sec")
    assert {(x["kind"], x["id"]) for x in left} == {("exception", "identity:bot"), ("exception", "task:job")}
    assert {x["id"] for x in offboarding.unsettled("ann")} == {"bot", "job"}
    with pytest.raises(identity.IdentityError, match="负责人已离开"):
        issue()
    with pytest.raises((offboarding.OffboardingError, identity.IdentityError)):
        offboarding.may_run("job")
    offboarding.exempt("identity", "bot", "sec2", 7, "重新确认")
    issue()
    assert state("sec") == {("exception", "task:job"): "未核销"}
    offboarding.stop("exception", "task:job", "不再需要")
    assert offboarding.unsettled("sec") == [] and [x["id"] for x in offboarding.unsettled("ann")] == ["job"]


# ---------- the signer of a risk acceptance ----------

@pytest.fixture
def accepted(crew):
    aid = assets.add({**CARD, "policy_gateway": False, "owners": {"business": "own", "technical": "ann"}})
    r = assets.accept_risk(aid, "AGT-07", "试点", "人工", "biz", 30)
    assets.sign_risk(r, "sec")
    assert assets.approve(aid, "sec") == "approved"
    return aid, r, identity.create("bot", aid, "ann", {"crm": ["read"]}, "service")


@pytest.mark.parametrize("who,next_one", [("biz", "biz2"), ("sec", "sec2")])
def test_a_risk_acceptance_rests_on_people_who_are_here(accepted, who, next_one):
    aid, r, key = accepted
    issue = lambda: identity.issue("bot", key, "crm", ["read"])
    issue()
    assert [x["id"] for x in offboarding.deactivate(who)] == [r]
    assert not assets.risk(r)["in_force"] and assets.risk(r)["missing"] and assets.validity(aid).reason == "exception_ended"
    with pytest.raises(identity.IdentityError, match="例外已失效"):
        issue()
    assert who in assets.risk(r)["accepted_by"], "the history stays"
    assert assets.sign_risk(r, next_one) == []
    issue()
    assert offboarding.unsettled(who) == []


def test_the_successor_can_sign_before_the_last_day_so_nothing_stops(accepted):
    aid, r, _ = accepted
    assets.sign_risk(r, "biz2")
    assert offboarding.deactivate("biz") == [] and assets.approved(aid)


def test_ending_a_risk_acceptance_opens_its_gap(accepted):
    aid, r, _ = accepted
    offboarding.deactivate("biz")
    offboarding.stop("risk", r, "改用网关")
    assert offboarding.unsettled("biz") == [] and not assets.approved(aid)


def test_an_acceptance_that_expired_is_not_listed(accepted):
    with db() as c:
        c.execute("UPDATE risks SET expires=?", ((today() - timedelta(1)).isoformat(),))
    assert offboarding.deactivate("biz") == []


def test_an_approval_that_is_not_complete_needs_people_who_are_here(crew):
    people.add("adm", "adm", "admin", "1", PW)
    aid = assets.add({**CARD, "public": True, "owners": {"business": "own", "technical": "ann"}})
    a = assets.get(aid)
    assert a["level"] == "S3" and assets.approve(aid, "sec") == "review" and assets.approve(aid, "biz") == "review"
    offboarding.deactivate("sec")
    assert assets.lapsed_approvals(aid) == ["sec"] and assets.approve(aid, "adm") == "review"
    assert assets.approve(aid, "sec2") == "approved"


# ---------- the reviewer of an open review ----------

@pytest.mark.parametrize("step", ["opened", "judged"])
@pytest.mark.parametrize("settle", ["next reviewer", "dropped"])
def test_an_open_review_does_not_end_by_the_hand_of_somebody_who_left(crew, step, settle):
    decision.define(dict(SPEC, autonomy="A2", owner="own"))
    did = put()["id"]
    decision.open_case(did, "ann")
    if step == "judged":
        decision.own_judgement(did, "ann", "批准")
    assert [(x["kind"], x["id"]) for x in offboarding.deactivate("ann")] == [("review", did)]
    with pytest.raises(people.PeopleError):
        decision.finish(did, "ann", "批准") if step == "judged" else decision.own_judgement(did, "ann", "批准")
    assert decision.record(did)["final"] is None
    if settle == "dropped":
        offboarding.stop("review", did, "转给另一人")
        with pytest.raises(decision.DecisionError, match="先查看证据"):
            decision.own_judgement(did, "bob", "批准")
        assert offboarding.unsettled("ann") == []
    decision.open_case(did, "bob"), decision.own_judgement(did, "bob", "批准"), decision.finish(did, "bob", "批准")
    assert decision.record(did)["final"] == "批准" and offboarding.unsettled("ann") == []


def test_a_review_of_somebody_who_is_here_is_not_dropped(crew):
    decision.define(dict(SPEC, autonomy="A2", owner="own"))
    did = put()["id"]
    decision.open_case(did, "bob")
    assert state("bob") == {("review", did): "在用"}
    with pytest.raises(decision.DecisionError, match="离职"):
        offboarding.stop("review", did, "x")


def test_a_quality_check_that_was_left_open_is_listed(crew):
    decision.define(dict(SPEC, owner="own"))
    did = put()["id"]
    decision.open_case(did, "ann"), decision.own_judgement(did, "ann", "批准")
    assert decision.record(did)["state"] == "final" and [x["id"] for x in offboarding.deactivate("ann")] == [did]


# ---------- requests that wait for a release, and the right to close alerts alone ----------

@pytest.mark.parametrize("who", ["fin1", "desk"])
def test_a_payment_that_waits_needs_people_who_are_here(crew, monkeypatch, who):
    rid = verify.request("payment", "req", "video", {"payee": "ACME", "account": "A-1", "amount": 10})
    verify.callback(rid, "desk", "phone", "confirmed")
    for p in ("fin1", "fin2")[:verify.needed(verify.status(rid))]:
        verify.approve(rid, p)
    real = verify.time.time
    monkeypatch.setattr(verify.time, "time", lambda: real() + 25 * 3600)
    assert verify.status(rid)["missing"] == []
    assert [(x["kind"], x["id"]) for x in offboarding.deactivate(who)] == [("request", rid)]
    with pytest.raises(verify.VerifyError, match="不能放行"):
        verify.release(rid, "fin2")
    if who == "desk":
        verify.callback(rid, "bob", "phone", "confirmed")
    else:
        verify.approve(rid, "fin3")
    assert offboarding.unsettled(who) == [] and verify.release(rid, "fin2")


def test_the_right_to_close_alerts_alone_ends_with_the_person_who_gave_it(crew):
    with db(triage.SCHEMA) as c:
        c.execute("INSERT INTO triage_levels VALUES('UC-01','auto','k','sec',0)")
    assert triage.level_of("UC-01", "k") == "auto"
    assert [(x["kind"], x["id"]) for x in offboarding.deactivate("sec")] == [("triage", "UC-01")]
    assert triage.level_of("UC-01", "k") == "suggest" and triage.level_of("UC-01", "other") == "shadow"
    offboarding.stop("triage", "UC-01", "重新评估")
    assert offboarding.unsettled("sec") == []


# ---------- the list ----------

def test_the_command_names_who_has_to_confirm(accepted, person):
    offboarding.deactivate("biz")
    code, out = person("offboard", "list", "biz")
    assert code == 1 and "签署的风险接受" in out and accepted[1] in out and "sign-risk" in out and "未核销 1 项" in out


def test_every_grant_can_be_listed_and_has_a_way_out():
    assert set(offboarding.GRANTS) == {"exception", "risk", "review", "request", "triage"} and all(how for _, how in offboarding.GRANTS.values())
