"""AGT-23, DET-16: a command that was issued is not an effect that was confirmed. IAM-01: an approval that ended also ends its identity."""
from datetime import timedelta

import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from inspection_runtime.state_store import Audit, db, today
from nonhuman_identity import agent_identities
from tool_testing.answers import REASONS
from tool_testing.scenes.nonhuman_identity import bot  # noqa: F401 - fixtures
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


@pytest.fixture
def staff():
    for p, r in (("sec", "security"), ("biz", "business"), ("own", "business"), ("ann", "employee")):
        seed(p, p, r, f"010-{p}", "correct horse battery")


events = lambda name: [e for e in Audit().read() if e["event"] == name]


def review(aid, days_ago):
    with db() as c:
        c.execute("UPDATE assets SET next_review=? WHERE id=?", ((today() - timedelta(days_ago)).isoformat(), aid))


# ---------- an approval that ended (IAM-01) ----------

def test_an_asset_that_is_not_approved_any_more_gets_no_token(staff):
    aid, secret = bot()
    assert agent_identities.issue("bot", secret, "crm", ["read"]) and not events("identity_grace")
    asset_intake.change(aid, by="ann", purpose="换了用途")
    with pytest.raises(agent_identities.IdentityError, match="尚未批准"):
        agent_identities.issue("bot", secret, "crm", ["read"])
    asset_intake.approve(aid, "sec")
    assert agent_identities.issue("bot", secret, "crm", ["read"])
    with db() as c:
        c.execute("DELETE FROM assets")
    with pytest.raises(agent_identities.IdentityError, match="未登记"):
        agent_identities.issue("bot", secret, "crm", ["read"])
    assert [e["reason"] for e in events("token_denied")] == ["not_approved", "unregistered"]


@pytest.mark.parametrize("late", [False, True])
def test_an_exception_that_ended_has_no_grace_even_when_the_review_is_late_too(staff, late):
    aid = asset_intake.add({**CARD, "name": "bot", "type": "agent", "policy_gateway": False, "max_data_level": "L3", "owners": {"business": "own", "technical": "ann"}})
    rid = asset_intake.accept_risk(aid, "AGT-07", "试点", "人工复核", "biz", 30)
    asset_intake.sign_risk(rid, "sec")
    assert asset_intake.approve(aid, "sec") == "approved"
    secret = agent_identities.create("bot", aid, "ann", {"crm": ["read"]}, mode="service")
    assert agent_identities.issue("bot", secret, "crm", ["read"])
    with db() as c:
        c.execute("UPDATE risks SET expires=?", ((today() - timedelta(1)).isoformat(),))
    if late:
        review(aid, 1)
    with pytest.raises(agent_identities.IdentityError, match="例外已失效"):
        agent_identities.issue("bot", secret, "crm", ["read"])
    assert events("token_denied")[-1]["reason"] == "exception_ended" and not events("identity_grace")
