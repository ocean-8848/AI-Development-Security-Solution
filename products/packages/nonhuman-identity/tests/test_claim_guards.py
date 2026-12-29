"""Guards for controls that a product page lists under 完全做到的控制. Each test breaks when one requirement of the control is taken out of the code.

tests/claims.json says which tests guard which control. handbook/site/checks/check.mjs compares it with the product pages."""
import pytest

from ai_asset_registry import asset_intake
from human_approval import reviewers
from inspection_runtime.state_store import db
from nonhuman_identity import agent_identities
from tool_testing.answers import REASONS
from tool_testing.scenes.human_approval import staff  # noqa: F401 - fixtures
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
PW = "correct horse battery"


# ---------- K05, K06, K12, K28: functions behind controls that are only partly done ----------

def test_iam07_an_elevation_is_short_and_never_approved_by_the_one_who_gets_it(staff):
    asset_intake.approve(asset_intake.add(CARD), "biz2"), asset_intake.approve("refund", "sec")
    secret = agent_identities.create("refund", "refund", "sec", {"https://pay": ["read"]})
    jid = agent_identities.request_jit("refund", "https://pay", "refund:bulk", "sec", "月末")
    with pytest.raises(agent_identities.IdentityError, match="受益用户"):  # sec has the role, so only this rule stops it
        agent_identities.approve_jit(jid, "sec")
    seed("sec2", "sec2", "security", "1", PW)
    agent_identities.approve_jit(jid, "sec2")
    with db() as c:
        c.execute("UPDATE jit SET until=until-900")
    with pytest.raises(agent_identities.IdentityError, match="范围超出授权"):  # 15 minutes later
        agent_identities.issue("refund", secret, "https://pay", ["refund:bulk"], agent_identities.user_token("sec"))
