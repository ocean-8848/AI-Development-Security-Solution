"""AGT-01, AGT-08, AGT-09: a declaration cannot hide a change, an approval is for what the person saw, and a low source level finds its way through tasks and histories."""
import copy

import pytest

from nonhuman_identity import agent_identities
from tool_gateway import shared_mcp_gateway
from tool_testing.scenes.combined import hub  # noqa: F401 - fixtures


def login(pid):
    return agent_identities.user_token(pid, audience=shared_mcp_gateway.HUB_AUD)


# ---------- 3. what an approval is for ----------

async def test_a_changed_catalog_reaches_a_person_who_is_already_connected(hub):
    tool = "release.deploy_test"
    await hub.call(login("dev"), "cli", tool, {"builds": [1]})
    eng = hub.engines["dev"]
    eng.trust, calls = "T2", eng.calls
    hub.cat.tools[tool] = copy.copy(hub.cat.tools[tool])
    hub.cat.tools[tool].risk = "R3"
    with pytest.raises(shared_mcp_gateway.HubError):
        await hub.call(login("dev"), "cli", tool, {"builds": [1]})
    assert len(hub.sent) == 1 and hub.engines["dev"].policy.tools[tool].risk == "R3"
    assert hub.engines["dev"].trust == "T2" and hub.engines["dev"].calls >= calls, "a new policy is not a new session"
