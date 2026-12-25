"""The credential of a task ends: by time, by a person, with the role, and in another client. Only a person here gets one."""
import time

import pytest

from human_approval import reviewers
from inspection_runtime.state_store import db
from nonhuman_identity import agent_identities, offboarding
from tool_gateway import shared_mcp_gateway as hub_module
from tool_testing.people import seed
from tool_testing.scenes.combined import hub  # noqa: F401 - fixtures


def login(pid):
    return agent_identities.user_token(pid, audience=hub_module.HUB_AUD)


async def go(hub, credential, client="cli", who="dev"):  # noqa: F811
    return await hub.call(login(who), client, "release.list", {}, credential)


def test_who_gets_a_credential(hub):  # noqa: F811
    for who in ("", "nobody", "agent:refund"):
        with pytest.raises(reviewers.PeopleError):
            hub_module.start_task(hub.state, "T-1", who, client="cli")
    for wrong in ({"client": ""}, {"client": "cli", "hours": 0}, {"client": "cli", "hours": 25}, {"client": "cli", "hours": float("nan")}):
        with pytest.raises(hub_module.HubError):
            hub_module.start_task(hub.state, "T-1", "dev", **wrong)


async def test_it_ends_by_time_and_by_a_person(hub):  # noqa: F811
    a, b = (hub_module.start_task(hub.state, t, "dev", client="cli")[1] for t in ("T-1", "T-2"))
    await go(hub, a)
    with db(hub_module.SCHEMA) as c:
        assert all(abs(r["expires"] - r["issued"] - 8 * 3600) < 1 for r in c.execute("SELECT * FROM hub_task_credentials"))
        c.execute("UPDATE hub_task_credentials SET expires=? WHERE task='T-1'", (time.time() - 1,))
    with pytest.raises(hub_module.HubError, match="已过期"):
        await go(hub, a)
    assert hub_module.end_task("T-2", "dev2") == 0, "the task of somebody else"
    await go(hub, b)
    assert hub_module.end_task("T-2", "sec") == 1
    with pytest.raises(hub_module.HubError, match="已吊销"):
        await go(hub, b)


async def test_it_belongs_to_one_client_and_to_the_role_of_that_day(hub):  # noqa: F811
    a = hub_module.start_task(hub.state, "T-1", "dev", client="cli")[1]
    with pytest.raises(hub_module.HubError, match="另一个客户端"):
        await go(hub, a, client="cursor")
    seed("adm", "adm", "admin", "1", "correct horse battery")
    offboarding.change_role("dev", "business", "adm")
    with pytest.raises(hub_module.HubError, match="旧角色"):
        await go(hub, a)
