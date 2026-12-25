"""Red-blue round 2: each attack the red team reproduced, and the normal use the fix must still let through."""
import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from nonhuman_identity import agent_identities, offboarding
from tool_testing.answers import REASONS
from tool_testing.people import seed, somebody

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

def test_token_of_a_person_who_left_stops_working(ag1):
    t = agent_identities.issue("ag1", ag1, "crm", ["read"], agent_identities.user_token("bob"))
    assert agent_identities.check(t, "crm", "read")["sub"] == "bob"
    offboarding.deactivate("bob", somebody("admin"))
    with pytest.raises(agent_identities.IdentityError):
        agent_identities.check(t, "crm", "read")
