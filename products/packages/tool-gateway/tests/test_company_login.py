"""K07 shared gateway: login with the identity provider of the company, the agent's own token, and the gateway's own workload token.

nonhuman-identity is an optional tool, so small stand-ins with its interface take its place here. The real ones: tests/integration."""
from types import SimpleNamespace

import jwt
import pytest

from human_approval import reviewers
from tool_gateway import shared_mcp_gateway
from tool_gateway.shared_mcp_gateway import HUB_AUD, HubError
from tool_testing.people import seed
from tool_testing.places import TOOLS

EXAMPLE = TOOLS / "examples/shared-mcp-gateway.yaml"
COMPANY, OURS, KEY = "https://login.corp.example", "adss-identity", "k" * 32
HUB = "https://mcp-hub.corp.example/mcp"


def token(issuer=COMPANY, person="dev", **claims):
    return jwt.encode({"iss": issuer, "sub": person, **claims}, KEY, "HS256")


@pytest.fixture
def world(monkeypatch):
    """The two parts of nonhuman-identity that the gateway calls, and what they were asked."""
    seed("dev", "dev", "employee", "1", "correct horse battery")
    w = SimpleNamespace(issued=[], made=[], agents=[], sent=[], published={"resource": HUB, "issuer": COMPANY, "scopes": ["openid", "groups"]})

    class IdentityError(ValueError):
        pass

    class OidcError(ValueError):
        pass

    def issuer_of(t):
        try:
            return jwt.decode(t, options={"verify_signature": False}).get("iss")
        except jwt.PyJWTError:
            return None

    def mcp_user(t):
        try:
            return reviewers.get(jwt.decode(t, KEY, ["HS256"], issuer=COMPANY, options={"verify_aud": False})["sub"])
        except (jwt.PyJWTError, reviewers.PeopleError) as e:
            raise OidcError(f"令牌无效：{e}") from e

    def issue(agent, secret, audience, scopes, **kw):
        w.issued.append({"agent": agent, "secret": secret, "scopes": scopes, **kw})
        return token(OURS, jti="J1")

    def user_token(person, ttl, audience):
        w.made.append((person, ttl, audience))
        return f"our own statement about {person}"

    def authorise(t, right, audience, person, user_rights):
        w.agents.append((t, right, audience, person, user_rights(reviewers.get(person))))
        if t != "good":
            raise IdentityError("没有 Agent 令牌" if not t else "令牌无效")
        return {"agent": "coder", "user": person}
    w.identity = SimpleNamespace(ISSUER=OURS, IdentityError=IdentityError, issue=issue, user_token=user_token, authorise=authorise)
    w.company = SimpleNamespace(OidcError=OidcError, issuer_of=issuer_of, mcp_user=mcp_user, mcp=lambda: w.published)
    monkeypatch.setattr(shared_mcp_gateway, "identities", lambda: w.identity)
    monkeypatch.setattr(shared_mcp_gateway, "company_login", lambda: w.company)

    async def send(server, headers, tool, args):
        w.sent.append(headers)
        return {"content": [{"type": "text", "text": "ok"}], "structured": None, "is_error": False}
    w.hub = shared_mcp_gateway.Hub(shared_mcp_gateway.Catalog.load(EXAMPLE), "s", send)
    return w


async def test_the_company_token_is_a_login_and_goes_no_further(world):
    tok = token(azp="claude-code")
    assert world.hub.user(tok)["client"] == "claude-code"  # what a task credential is bound to
    assert "release.deploy_test" in world.hub.tools(tok) and "analytics.query" not in world.hub.tools(tok)
    await world.hub.call(tok, "x", "release.list", {})
    assert world.made == [("dev", 60, HUB_AUD)] and world.issued[0]["subject_token"] == "our own statement about dev" and tok not in str(world.sent)


@pytest.mark.parametrize("bad", [token(person="gone"), jwt.encode({"iss": COMPANY, "sub": "dev"}, "x" * 32, "HS256"), token(OURS), token("https://evil.example"), "x.y.z"])
async def test_a_token_that_the_check_refuses_reaches_nothing(world, bad):
    with pytest.raises(HubError, match="令牌无效"):
        await world.hub.call(bad, "x", "release.list", {})
    assert world.sent == world.issued == []


async def test_without_the_company_login_its_tokens_are_refused(world, monkeypatch):
    monkeypatch.setattr(shared_mcp_gateway, "company_login", lambda: None)
    with pytest.raises(HubError, match="令牌无效"):
        await world.hub.call(token(), "x", "release.list", {})


async def test_agent_and_person_are_both_checked(world):
    await world.hub.call(token(), "says-anything", "release.list", {}, agent_token="good")
    assert world.agents[0][:4] == ("good", "release.list", HUB_AUD, "dev") and "release.list" in world.agents[0][4] and "analytics.query" not in world.agents[0][4]
    assert world.issued[0]["via"] == "good"  # the internal server sees who called
    with pytest.raises(HubError, match="令牌无效"):
        await world.hub.call(token(), "x", "release.list", {}, agent_token="bad")
    await world.hub.call(token(), "x", "release.list", {})  # the example does not ask for it
    assert "via" not in world.issued[-1]
    world.hub.cat.require_agent = True
    with pytest.raises(HubError, match="没有 Agent 令牌"):
        await world.hub.call(token(), "x", "release.list", {})
    assert len(world.sent) == 2


async def test_over_http_a_missing_login_is_401_and_says_where_to_log_in(world):
    import httpx2
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}

    async def ask(tok=None):
        app = shared_mcp_gateway.build(world.hub).http_app(path="/mcp")
        async with app.router.lifespan_context(app), httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="https://mcp-hub.corp.example") as c:
            r = await c.post("/mcp", json=init, headers={"Accept": "application/json, text/event-stream"} | ({"Authorization": f"Bearer {tok}"} if tok else {}))
            return r, await c.get("/.well-known/oauth-protected-resource/mcp")
    r, meta = await ask()
    where = "https://mcp-hub.corp.example/.well-known/oauth-protected-resource/mcp"
    assert r.status_code == 401 and f'resource_metadata="{where}"' in r.headers["www-authenticate"]
    m = meta.json()
    assert m["resource"] == HUB and [x.rstrip("/") for x in m["authorization_servers"]] == [COMPANY] and m["scopes_supported"] == ["openid", "groups"]
    assert (await ask("x.y.z"))[0].status_code == 401 and (await ask(token()))[0].status_code == 200
    world.published = None  # no metadata without a provider, but a login is still needed
    r, meta = await ask()
    assert r.status_code == 401 and meta.status_code == 404


def test_the_token_file_is_read_for_every_token(world, person, monkeypatch, tmp_path):
    started, f = {}, tmp_path / "token"
    monkeypatch.setattr(shared_mcp_gateway, "build", lambda h: SimpleNamespace(run=lambda **kw: started.update(kw, hub=h)))
    f.write_text("one\n")
    assert person("tool-gateway", "shared-mcp", "serve", str(EXAMPLE), "--token-file", str(f))[0] == 0
    hub, dev = started["hub"], reviewers.get("dev")
    assert started["path"] == "/mcp"
    hub.credentials(dev, token(), "release.list", "R0")
    f.write_text("two\n")
    hub.credentials(dev, token(), "release.list", "R0")
    assert [x["secret"] for x in world.issued] == ["one", "two"]
    for spoil in (lambda: f.write_bytes(b"\xff\xfe"), f.unlink):
        spoil()
        with pytest.raises(HubError, match="凭证"):
            hub.credentials(dev, token(), "release.list", "R0")


async def test_data_that_may_not_flow_there_is_refused_before_anybody_is_asked(world):
    """A service account can never carry R3, so no person is asked for a call that could not go out."""
    hub = world.hub
    seed("biz", "biz", "business", "1", "correct horse battery")
    hub.cat.tools["analytics.query"].max_level = "L2"
    hub._engine(hub.user(token(person="biz"))).level = "L3"
    with pytest.raises(HubError, match="服务账号"):
        await hub.call(token(person="biz"), "x", "analytics.query", {})
    assert not hub.state.pending()
