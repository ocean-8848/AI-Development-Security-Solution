"""Red-blue round 2: each attack the red team reproduced, and the normal use the fix must still let through."""
import time

import jwt
import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from nonhuman_identity import agent_identities
from tool_testing.answers import REASONS
from tool_testing.people import seed

PW = "correct horse battery"
CARD = {"type": "agent", "name": "ag1", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


@pytest.fixture
def ag1():
    for pid, role in (("sec1", "security"), ("bob", "employee"), ("biz", "business"), ("dev", "employee")):
        seed(pid, pid, role, "010-1", PW)
    asset_intake.approve(asset_intake.add(CARD), "sec1")
    return agent_identities.create("ag1", "ag1", "dev", {"crm": ["read"]})


# ---------- 4. K12 identity and JIT ----------

@pytest.mark.parametrize("audience,scope", [("crm", "read admin delete"), ("crm", "admin"), ("crm", "*"), ("crm", "orders:*"), ("c rm", "read"),
                                            ("crm", "Read"), ("crm", "read\tdelete"), ("crm", "ｒｅａｄ"), ("crm", "all:write"), ("crm", "x" * 200)])
def test_jit_request_is_checked(ag1, audience, scope):
    with pytest.raises(agent_identities.IdentityError):
        agent_identities.request_jit("ag1", audience, scope, "bob", "need")


def test_jit_token_ends_with_the_approval(ag1, monkeypatch):
    from inspection_runtime.state_store import db
    first, second = (agent_identities.request_jit("ag1", "crm", scope, "bob", "refund batch") for scope in ("orders:write", "orders:close"))
    for jid in (first, second):
        agent_identities.approve_jit(jid, "sec1")
    user = agent_identities.user_token("bob")
    whole = int(time.time())
    clock = [whole + 0.9]  # the test sets the clock: a real one can pass a full second between two lines
    monkeypatch.setattr(agent_identities.time, "time", lambda: clock[0])
    with db(agent_identities.SCHEMA) as c:
        c.execute("UPDATE jit SET until=?", (clock[0] + 60,))
    t = agent_identities.issue("ag1", ag1, "crm", ["orders:write"], user, ttl=900)
    assert jwt.decode(t, options={"verify_signature": False})["exp"] == whole + 60
    clock[0] += 59.5  # the approval still counts, but less than a full second is left
    with pytest.raises(agent_identities.IdentityError, match="即将到期"):
        agent_identities.issue("ag1", ag1, "crm", ["orders:close"], user, ttl=900)
    clock[0] += 1
    with pytest.raises(agent_identities.IdentityError, match="范围超出授权"):
        agent_identities.issue("ag1", ag1, "crm", ["orders:close"], user, ttl=900)


def test_normal_jit_and_grants_still_work(ag1):
    jid = agent_identities.request_jit("ag1", "crm", "orders:write", "bob", "refund batch")
    agent_identities.approve_jit(jid, "sec1")
    t = agent_identities.issue("ag1", ag1, "crm", ["orders:write"], agent_identities.user_token("bob"))
    assert agent_identities.check(t, "crm", "orders:write")["scope"] == "orders:write"
    assert agent_identities.create("ag2", "ag1", "dev", {"https://pay": ["refund:create", "order.read"]})
