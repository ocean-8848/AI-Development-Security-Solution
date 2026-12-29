"""Controls that a product page lists under 完全做到的控制 and that no other test covers. Remove the feature and the test must fail."""
import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from inspection_runtime.state_store import db
from nonhuman_identity import agent_identities
from tool_testing.answers import REASONS
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
PW = "correct horse battery"


@pytest.fixture
def staff():
    for pid, role in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("rev", "reviewer"), ("help", "helpdesk"), ("sec2", "security")):
        seed(pid, pid, role, f"010-{pid}", PW)


def test_iam07_an_elevation_ends(staff):
    aid = asset_intake.add(CARD)
    asset_intake.approve(aid, "sec")
    secret = agent_identities.create("refund", aid, "dev", {"https://pay": ["read"]})
    jid = agent_identities.request_jit("refund", "https://pay", "refund:bulk", "biz", "月末")
    agent_identities.approve_jit(jid, "sec")
    with db() as c:
        c.execute("UPDATE jit SET until=until-?", (agent_identities.JIT_TTL + 1,))
    with pytest.raises(agent_identities.IdentityError, match="范围超出授权"):
        agent_identities.issue("refund", secret, "https://pay", ["refund:bulk"], agent_identities.user_token("biz"))
