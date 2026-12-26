"""The credential of a task ends: by time, by a person, with the role, and in another client. Only a person here gets one."""
import asyncio
import time

import pytest

from human_approval import reviewers
from inspection_runtime.state_store import Audit, db
from nonhuman_identity import agent_identities, offboarding
from tool_gateway import shared_mcp_gateway as hub_module
from tool_testing.people import seed
from tool_testing.places import TOOLS
from tool_testing.scenes.combined import hub  # noqa: F401 - fixtures


def login(pid, client="cli"):
    return agent_identities.user_token(pid, audience=hub_module.HUB_AUD, client=client)


async def go(hub, credential, client="cli", who="dev", header="cli"):  # noqa: F811
    return await hub.call(login(who, client), header, "release.list", {}, credential)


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


async def test_the_name_in_a_header_is_no_client(hub):  # noqa: F811
    """Whoever copied the credential can write X-ADSS-Client: cli as well. Only the login token says which client it is."""
    a = hub_module.start_task(hub.state, "T-1", "dev", client="cli")[1]
    for client, why in (("evil", "另一个客户端"), ("", "登录令牌没有写明客户端")):
        with pytest.raises(hub_module.HubError, match=why):
            await go(hub, a, client=client, header="cli")
    await go(hub, a, header="whatever")
    assert [e["client"] for e in Audit().read() if e["event"] == "hub_call"] == ["cli"]


async def test_a_company_can_accept_the_label_and_then_it_is_only_a_label(hub):  # noqa: F811
    a = hub_module.start_task(hub.state, "T-1", "dev", client="cli")[1]
    hub.cat.task_client = "label"
    await go(hub, a, client="", header="cli")
    with pytest.raises(hub_module.HubError, match="另一个客户端"):  # a token that says the client still counts more
        await go(hub, a, client="evil", header="cli")


def test_the_catalog_says_which_of_the_two(tmp_path):
    f = tmp_path / "c.yaml"
    text = (TOOLS / "examples/shared-mcp-gateway.yaml").read_text("utf-8")
    f.write_text(text, "utf-8")
    assert hub_module.Catalog.load(f).task_client == "token"
    f.write_text(text + "\ntask_client: label\n", "utf-8")
    assert hub_module.Catalog.load(f).task_client == "label"
    f.write_text(text + "\ntask_client: header\n", "utf-8")
    with pytest.raises(hub_module.HubError, match="task_client"):
        hub_module.Catalog.load(f)


async def test_a_credential_that_ends_while_the_call_is_judged_sends_nothing(hub, monkeypatch):  # noqa: F811
    a = hub_module.start_task(hub.state, "T-1", "dev", client="cli")[1]
    judged, go_on, first = asyncio.Event(), asyncio.Event(), hub._versions

    async def slow(*x):
        judged.set()
        await go_on.wait()
        return await first(*x)
    monkeypatch.setattr(hub, "_versions", slow)
    call = asyncio.create_task(go(hub, a))
    await judged.wait()
    assert hub_module.end_task("T-1", "dev") == 1
    go_on.set()
    with pytest.raises(hub_module.HubError, match="已吊销"):
        await call
    assert not hub.sent


async def test_what_already_went_out_is_not_called_back(hub, monkeypatch):  # noqa: F811
    """The limit that the documentation names: the internal server has the request."""
    a, first = hub_module.start_task(hub.state, "T-1", "dev", client="cli")[1], hub.send

    async def send(*x):
        hub_module.end_task("T-1", "dev")
        return await first(*x)
    monkeypatch.setattr(hub, "send", send)
    assert not (await go(hub, a))["is_error"]
    with pytest.raises(hub_module.HubError, match="已吊销"):
        await go(hub, a)
