"""What the tests of several files start with."""
from ai_asset_registry import asset_intake
from nonhuman_identity import agent_identities
from tool_testing.answers import REASONS


def bot(name="bot"):
    aid = asset_intake.add({**CARD, "name": name, "type": "agent", "owners": {"business": "own", "technical": "ann"}})
    assert asset_intake.approve(aid, "sec") == "approved"
    return aid, agent_identities.create(name, aid, "ann", {"crm": ["read"]}, mode="service")


CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
