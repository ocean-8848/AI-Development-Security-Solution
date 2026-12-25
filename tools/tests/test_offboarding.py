"""K12: what a person leaves behind stops on the same day, until somebody takes it over, switches it off or accepts it for a limited time."""
import time

import pytest

from adss import assets, identity, offboarding, people, secretstore, siem
from adss.store import Audit, db
from test_governance import CARD

PW = "correct horse battery"
AUD, SCOPE = "https://crm", "order:read"


@pytest.fixture
def bot():
    for pid, role in (("sec", "security"), ("ann", "employee"), ("bob", "employee"), ("cat", "employee"), ("biz", "business"), ("dev", "employee")):
        people.add(pid, pid, role, "010", PW)
    aid = assets.add(CARD)
    assets.approve(aid, "sec")
    return identity.create("nightly", aid, "ann", {AUD: [SCOPE]}, "service")


issue = lambda secret: identity.issue("nightly", secret, AUD, [SCOPE])


def test_an_identity_stops_on_the_day_its_owner_leaves_and_works_after_the_handover(bot):
    from adss import offboarding
    token = issue(bot)
    identity.check(token, AUD, SCOPE)
    offboarding.deactivate("ann")
    with pytest.raises(identity.IdentityError, match="负责人已离开"):
        issue(bot)
    with pytest.raises(identity.IdentityError, match="负责人已离开"):
        identity.check(token, AUD, SCOPE)
    with pytest.raises(identity.IdentityError, match="负责人已离开"):
        identity.restore("nightly", "sec")
    with pytest.raises(people.PeopleError):
        offboarding.transfer("identity", "nightly", "ann", "sec")
    new = offboarding.transfer("identity", "nightly", "bob", "sec")
    assert identity.check(issue(new), AUD, SCOPE)["act"]["sub"] == "nightly"
    with pytest.raises(identity.IdentityError):  # the person who left knew the old secret and the old token
        issue(bot)
    with pytest.raises(identity.IdentityError):
        identity.check(token, AUD, SCOPE)


def test_a_task_does_not_run_until_it_is_settled(bot):
    from adss import offboarding
    offboarding.add_task("nightly-report", "nightly", "cat", "每天 02:00")
    offboarding.may_run("nightly-report")
    offboarding.deactivate("cat")  # the owner of the task, not of the identity
    with pytest.raises(offboarding.OffboardingError, match="负责人已离开"):
        offboarding.may_run("nightly-report")
    offboarding.transfer("task", "nightly-report", "bob", "sec")
    offboarding.may_run("nightly-report")
    offboarding.deactivate("ann")  # now the owner of the identity
    with pytest.raises(identity.IdentityError, match="负责人已离开"):
        offboarding.may_run("nightly-report")
    offboarding.exempt("identity", "nightly", "sec", 7, "月底结账后移交")
    offboarding.may_run("nightly-report")
    offboarding.stop("task", "nightly-report", "不再需要")
    with pytest.raises(offboarding.OffboardingError, match="停用"):
        offboarding.may_run("nightly-report")
    with pytest.raises(offboarding.OffboardingError, match="没有登记"):
        offboarding.may_run("ghost")


def test_the_three_lists_of_a_person_and_what_is_still_open(bot):
    from adss import offboarding
    offboarding.add_task("report", "nightly", "ann", "每天"), offboarding.add_task("sync", "nightly", "ann", "每小时")
    secretstore.put("crm/key", "value-of-the-key", ["nightly"], owner="ann"), secretstore.put("other/key", "value-2", ["nightly"], owner="bob")
    state = lambda: {(i["kind"], i["id"]): i["state"] for i in offboarding.items("ann")}
    everything = {("identity", "nightly"), ("secret", "crm/key"), ("task", "report"), ("task", "sync")}
    assert set(state()) == everything and set(state().values()) == {"在用"} and offboarding.unsettled("ann") == []
    offboarding.deactivate("ann")
    assert set(state().values()) == {"未核销"}
    assert [e for e in Audit().read() if e["event"] == "person_deactivated"][-1]["unsettled"] == ["identity:nightly", "secret:crm/key", "task:report", "task:sync"]
    offboarding.transfer("secret", "crm/key", "bob", "sec"), offboarding.transfer("identity", "nightly", "bob", "sec")
    offboarding.stop("task", "report", "不再需要"), offboarding.exempt("task", "sync", "sec", 7, "等待接手人到岗")
    assert state() == {("identity", "nightly"): "已移交", ("secret", "crm/key"): "已移交", ("task", "report"): "已停用", ("task", "sync"): "例外"}
    assert offboarding.unsettled("ann") == [] and secretstore.lease("crm/key", "nightly")[1] == "value-of-the-key"
    with db() as c:
        c.execute("UPDATE owner_exceptions SET until=?", (time.time() - 1,))
    assert [i["id"] for i in offboarding.unsettled("ann")] == ["sync"]


def test_who_may_hand_over_and_accept(bot):
    from adss import offboarding
    with pytest.raises(offboarding.OffboardingError, match="安全角色"):
        offboarding.transfer("identity", "nightly", "cat", "cat")  # taking over somebody else's identity
    offboarding.transfer("identity", "nightly", "bob", "ann")  # the owner, before leaving
    offboarding.deactivate("bob")
    for by, days, reason in (("cat", 7, "x"), ("sec", 0, "x"), ("sec", 31, "x"), ("sec", 7, " ")):
        with pytest.raises(people.PeopleError):
            offboarding.exempt("identity", "nightly", by, days, reason)
    for kind, item in (("identity", "ghost"), ("secret", "ghost"), ("task", "ghost"), ("robot", "x")):
        with pytest.raises(offboarding.OffboardingError):
            offboarding.transfer(kind, item, "cat", "sec")


def test_an_exception_is_for_one_owner(bot):
    from adss import offboarding
    offboarding.deactivate("ann")
    offboarding.exempt("identity", "nightly", "sec", 30, "x")
    issue(bot)
    new = offboarding.transfer("identity", "nightly", "bob", "sec")
    offboarding.deactivate("bob")
    with pytest.raises(identity.IdentityError, match="负责人已离开"):
        issue(new)


def test_uc21_activity_after_the_owner_left_is_an_alert(bot):
    from adss import offboarding
    offboarding.add_task("report", "nightly", "ann", "每天")
    issue(bot), offboarding.may_run("report")
    assert siem.run() == []
    offboarding.deactivate("ann")
    assert siem.run() == []  # nothing has moved yet
    with pytest.raises(identity.IdentityError):
        issue(bot)
    assert {a["rule"] for a in siem.run()} == {"UC-21"}
    with pytest.raises(offboarding.OffboardingError):
        offboarding.may_run("report")
    assert {a["rule"] for a in siem.run()} == {"UC-21"}
