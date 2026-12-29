"""What the tests of several files start with."""
import pytest

from ai_asset_registry import asset_intake
from credential_management import credential_vault
from human_approval import reviewers
from nonhuman_identity import agent_identities
from tool_gateway import shared_mcp_gateway
from tool_testing.answers import REASONS
from tool_testing.places import TOOLS
from tool_testing.people import seed

CARD = {"type": "agent", "name": "refund", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2",
        "public": False, "reasons": REASONS, "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}
EXAMPLE = TOOLS / "examples/shared-mcp-gateway.yaml"
PW = "correct horse battery"


@pytest.fixture
def hub():
    for pid, role in (("sec", "security"), ("biz", "business"), ("dev", "employee"), ("dev2", "employee")):
        seed(pid, pid, role, "010-1", PW)
    aid = asset_intake.add({**CARD, "name": "mcp-hub"})
    asset_intake.approve(aid, "sec")
    secret = agent_identities.create("mcp-hub", aid, "sec", {"https://release.corp.example": ["release:read", "release:deploy-test"]})
    credential_vault.put("bi-service-account", "bi-svc-value-0123456789", ["mcp-hub"])
    sent = []

    async def send(server, headers, tool, args):
        sent.append({"url": server["url"], "headers": headers, "tool": tool, "args": args})
        text = args.get("reply", "ok")
        return {"content": [{"type": "text", "text": text}], "structured": None, "is_error": False}
    h = shared_mcp_gateway.Hub(shared_mcp_gateway.Catalog.load(EXAMPLE), secret, send)
    h.sent = sent
    return h
