"""K12: what a person leaves behind stops on the same day, until somebody takes it over, switches it off or accepts it for a limited time."""
import time

import pytest

from ai_asset_registry import asset_intake
from credential_management import credential_vault
from human_approval import reviewers
from incident_response import event_detection
from inspection_runtime.state_store import Audit, db
from nonhuman_identity import agent_identities
from tool_testing.answers import REASONS
from tool_testing.people import seed, somebody

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
PW = "correct horse battery"
AUD, SCOPE = "https://crm", "order:read"


@pytest.fixture
def bot():
    for pid, role in (("sec", "security"), ("ann", "employee"), ("bob", "employee"), ("cat", "employee"), ("biz", "business"), ("dev", "employee")):
        seed(pid, pid, role, "010", PW)
    aid = asset_intake.add(CARD)
    asset_intake.approve(aid, "sec")
    return agent_identities.create("nightly", aid, "ann", {AUD: [SCOPE]}, "service")


issue = lambda secret: agent_identities.issue("nightly", secret, AUD, [SCOPE])


def test_an_identity_stops_on_the_day_its_owner_leaves_and_works_after_the_handover(bot):
    from nonhuman_identity import offboarding
    token = issue(bot)
    agent_identities.check(token, AUD, SCOPE)
    offboarding.deactivate("ann", somebody("admin"))
    with pytest.raises(agent_identities.IdentityError, match="负责人已离开"):
        issue(bot)
    with pytest.raises(agent_identities.IdentityError, match="负责人已离开"):
        agent_identities.check(token, AUD, SCOPE)
    with pytest.raises(agent_identities.IdentityError, match="负责人已离开"):
        agent_identities.restore("nightly", "sec")
    with pytest.raises(reviewers.PeopleError):
        offboarding.transfer("identity", "nightly", "ann", "sec")
    new = offboarding.transfer("identity", "nightly", "bob", "sec")
    assert agent_identities.check(issue(new), AUD, SCOPE)["act"]["sub"] == "nightly"
    with pytest.raises(agent_identities.IdentityError):  # the person who left knew the old secret and the old token
        issue(bot)
    with pytest.raises(agent_identities.IdentityError):
        agent_identities.check(token, AUD, SCOPE)


def test_a_task_does_not_run_until_it_is_settled(bot):
    from nonhuman_identity import offboarding
    offboarding.add_task("nightly-report", "nightly", "cat", "每天 02:00")
    offboarding.may_run("nightly-report")
    offboarding.deactivate("cat", somebody("admin"))  # the owner of the task, not of the identity
    with pytest.raises(offboarding.OffboardingError, match="负责人已离开"):
        offboarding.may_run("nightly-report")
    offboarding.transfer("task", "nightly-report", "bob", "sec")
    offboarding.may_run("nightly-report")
    offboarding.deactivate("ann", somebody("admin"))  # now the owner of the identity
    with pytest.raises(agent_identities.IdentityError, match="负责人已离开"):
        offboarding.may_run("nightly-report")
    offboarding.exempt("identity", "nightly", "sec", 7, "月底结账后移交")
    offboarding.may_run("nightly-report")
    offboarding.stop("task", "nightly-report", somebody(), "不再需要")
    with pytest.raises(offboarding.OffboardingError, match="停用"):
        offboarding.may_run("nightly-report")
    with pytest.raises(offboarding.OffboardingError, match="没有登记"):
        offboarding.may_run("ghost")


def test_the_three_lists_of_a_person_and_what_is_still_open(bot):
    from nonhuman_identity import offboarding
    offboarding.add_task("report", "nightly", "ann", "每天"), offboarding.add_task("sync", "nightly", "ann", "每小时")
    credential_vault.put("crm/key", "value-of-the-key", ["nightly"], owner="ann"), credential_vault.put("other/key", "value-2", ["nightly"], owner="bob")
    state = lambda: {(i["kind"], i["id"]): i["state"] for i in offboarding.items("ann")}
    everything = {("identity", "nightly"), ("secret", "crm/key"), ("task", "report"), ("task", "sync")}
    assert set(state()) == everything and set(state().values()) == {"在用"} and offboarding.unsettled("ann") == []
    offboarding.deactivate("ann", somebody("admin"))
    assert set(state().values()) == {"未核销"}
    assert [e for e in Audit().read() if e["event"] == "person_deactivated"][-1]["unsettled"] == ["identity:nightly", "secret:crm/key", "task:report", "task:sync"]
    offboarding.transfer("secret", "crm/key", "bob", "sec"), offboarding.transfer("identity", "nightly", "bob", "sec")
    offboarding.stop("task", "report", somebody(), "不再需要"), offboarding.exempt("task", "sync", "sec", 7, "等待接手人到岗")
    assert state() == {("identity", "nightly"): "已移交", ("secret", "crm/key"): "已移交", ("task", "report"): "已停用", ("task", "sync"): "例外"}
    assert offboarding.unsettled("ann") == [] and credential_vault.lease("crm/key", "nightly")[1] == "value-of-the-key"
    with db() as c:
        c.execute("UPDATE owner_exceptions SET until=?", (time.time() - 1,))
    assert [i["id"] for i in offboarding.unsettled("ann")] == ["sync"]


def test_who_may_hand_over_and_accept(bot):
    from nonhuman_identity import offboarding
    with pytest.raises(offboarding.OffboardingError, match="安全角色"):
        offboarding.transfer("identity", "nightly", "cat", "cat")  # taking over somebody else's identity
    offboarding.transfer("identity", "nightly", "bob", "ann")  # the owner, before leaving
    offboarding.deactivate("bob", somebody("admin"))
    for by, days, reason in (("cat", 7, "x"), ("sec", 0, "x"), ("sec", 31, "x"), ("sec", 7, " ")):
        with pytest.raises(reviewers.PeopleError):
            offboarding.exempt("identity", "nightly", by, days, reason)
    for kind, item in (("identity", "ghost"), ("secret", "ghost"), ("task", "ghost"), ("robot", "x")):
        with pytest.raises(offboarding.OffboardingError):
            offboarding.transfer(kind, item, "cat", "sec")


def test_an_exception_is_for_one_owner(bot):
    from nonhuman_identity import offboarding
    offboarding.deactivate("ann", somebody("admin"))
    offboarding.exempt("identity", "nightly", "sec", 30, "x")
    issue(bot)
    new = offboarding.transfer("identity", "nightly", "bob", "sec")
    offboarding.deactivate("bob", somebody("admin"))
    with pytest.raises(agent_identities.IdentityError, match="负责人已离开"):
        issue(new)


def test_uc21_activity_after_the_owner_left_is_an_alert(bot):
    from nonhuman_identity import offboarding
    offboarding.add_task("report", "nightly", "ann", "每天")
    issue(bot), offboarding.may_run("report")
    assert event_detection.run() == []
    offboarding.deactivate("ann", somebody("admin"))
    assert event_detection.run() == []  # nothing has moved yet
    with pytest.raises(agent_identities.IdentityError):
        issue(bot)
    assert {a["rule"] for a in event_detection.run()} == {"UC-21"}
    with pytest.raises(offboarding.OffboardingError):
        offboarding.may_run("report")
    assert {a["rule"] for a in event_detection.run()} == {"UC-21"}
