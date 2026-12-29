"""K12 with real providers in Docker: Dex for people, Kubernetes (k3s) for workloads, and the fastmcp client as a real MCP client. Skipped unless TEST_COMPANY_LOGIN=1. The containers are
started here and removed at the end; k3s needs --privileged.

Passed on 2026-12-26 with Dex 2.45.0 and k3s 1.34.1.
"""
import base64
import json
import os
import re
import socket
import subprocess
import threading
import time
from html import unescape
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx2
import pytest
import uvicorn
import yaml
from fastmcp import Client, FastMCP
from fastmcp.client.auth import OAuth
from fastmcp.server.dependencies import get_http_headers

from ai_asset_registry import asset_intake
from credential_management import credential_vault
from human_approval import reviewers
from inspection_runtime.state_store import db
from nonhuman_identity import agent_identities, company_login
from security_policies import tool_call_policy
from tool_gateway import approval_page, approval_rules, call_gateway, shared_mcp_gateway
from tool_testing.answers import KNOWN
from tool_testing.people import seed
from tool_testing.scenes.nonhuman_identity import CARD

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_COMPANY_LOGIN"), reason="TEST_COMPANY_LOGIN is not set")
DEX, K3S = "dexidp/dex:v2.45.0", "rancher/k3s:v1.34.1-k3s1"
PW = "correct horse battery"


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def leaves(pid):
    reviewers.deactivate(pid, "ciso", lambda who: [])


def docker(*args, **kw):
    r = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=180, **kw)
    assert r.returncode == 0, r.stderr[-1000:]
    return r.stdout.strip()


def dex_sub(user, connector):
    return base64.urlsafe_b64encode(b"\n" + bytes([len(user)]) + user.encode() + b"\x12" + bytes([len(connector)]) + connector.encode()).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def dex(tmp_path_factory):
    p, callback, page = port(), port(), port()
    url = f"http://127.0.0.1:{p}/dex"
    d = tmp_path_factory.mktemp("dex")
    (d / "config.yaml").write_text(yaml.safe_dump({
        "issuer": url, "storage": {"type": "memory"}, "web": {"http": "0.0.0.0:5556"}, "expiry": {"idTokens": "10m"}, "oauth2": {"skipApprovalScreen": True},
        "staticClients": [{"id": "company-web", "name": "Web", "secret": "web-secret-0123456789", "redirectURIs": ["http://localhost:9/cb", f"http://localhost:{page}/login/callback"]},
                          {"id": "mcp-client", "name": "MCP", "public": True, "redirectURIs": [f"http://localhost:{callback}/callback"]}],
        "connectors": [{"type": "mockCallback", "id": "mock", "name": "Mock"}]}), "utf-8")
    os.chmod(d, 0o755), os.chmod(d / "config.yaml", 0o644)
    cid = docker("run", "-d", "--rm", "-p", f"127.0.0.1:{p}:5556", "-v", f"{d}/config.yaml:/etc/dex/c.yaml:ro", DEX, "dex", "serve", "/etc/dex/c.yaml")
    try:
        for _ in range(100):
            try:
                httpx2.get(f"{url}/.well-known/openid-configuration", trust_env=False).raise_for_status()
                break
            except httpx2.HTTPError:
                time.sleep(0.2)
        yield {"url": url, "callback": callback, "page": page}
    finally:
        docker("rm", "-f", cid)


def browser(url, until):
    """What a person does in the browser: choose the connector that answers at once. Stops at the address of our page."""
    with httpx2.Client(trust_env=False, timeout=20) as c:
        for _ in range(12):
            if url.startswith(until):
                return url
            r = c.get(url)
            if r.is_redirect:
                url = urljoin(url, r.headers["location"])
            else:
                url = urljoin(url, unescape(re.search(r'href="([^"]*/auth/mock[^"]*)"', r.text)[1]))
    raise AssertionError(url)


@pytest.fixture
def setup(dex, tmp_path, monkeypatch):
    for pid, role in (("sec", "security"), ("dev", "employee"), ("biz", "business"), ("ciso", "admin")):
        seed(pid, pid, role, "010-1", PW)
    credential_vault.put("login/company-web", "web-secret-0123456789", [company_login.VAULT_AGENT])
    monkeypatch.setenv("COMPANY_LOGIN", str(tmp_path / "company-login.yaml"))
    monkeypatch.setattr(company_login, "_providers", {})

    def write(**change):
        (tmp_path / "company-login.yaml").write_text(yaml.safe_dump({"allow_http_localhost": True, "login": {
            "issuer": dex["url"], "person": {"claim": "sub", "map": {dex_sub("0-385-28089-0", "mock"): "dev"}},
            "roles": {"claim": "groups", "map": {"authors": "employee"}},
            "web": {"client_id": "company-web", "client_secret": "vault://login/company-web", "redirect_uris": ["http://localhost:9/cb"]}, **change}}), "utf-8")
    write()
    return write


def test_browser_login_with_dex(dex, setup):
    assert company_login.check() == []
    url, state = company_login.begin("http://localhost:9/cb")
    q = parse_qs(urlsplit(browser(url, "http://localhost:9/cb")).query)
    assert q["state"] == [state]
    assert company_login.finish(q["code"][0], state) == reviewers.get("dev")
    url, state = company_login.begin("http://localhost:9/cb")
    q = parse_qs(urlsplit(browser(url, "http://localhost:9/cb")).query)
    leaves("dev")
    with pytest.raises(company_login.OidcError, match="停用"):
        company_login.finish(q["code"][0], state)


def serve(app, p):
    s = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=p, log_level="error"))
    threading.Thread(target=s.run, daemon=True).start()
    while not s.started:
        time.sleep(0.05)
    return s


def test_an_approver_logs_in_with_dex_and_approves(dex, setup, tmp_path):
    """The approval page (K07) and the company login (K12) together: a real provider, a real server, cookies over HTTP."""
    base = f"http://localhost:{dex['page']}"
    setup(web={"client_id": "company-web", "client_secret": "vault://login/company-web", "redirect_uris": [f"{base}/login/callback"]})
    (tmp_path / "a.yaml").write_text(yaml.safe_dump({"url": base, "passphrase": False, "person_in_agent": ["mcp-hub"],
                                                     "approve": {"R3": {"roles": ["employee", "security"]}}}), "utf-8")
    cfg = approval_rules.load(tmp_path / "a.yaml")
    call_gateway.State().set_rules(cfg.rules, "sec")
    ask = lambda who: call_gateway.Engine(tool_call_policy.Policy(f"mcp-hub:{who}", {"r": {}}, {"r.deploy": tool_call_policy.ToolPolicy("R3", **KNOWN)}, "T1")).decide("r.deploy", {"v": "42"}).approval
    other, own = ask("sec"), ask("dev")
    server = serve(approval_page.app(cfg), dex["page"])
    try:
        with httpx2.Client(base_url=base, trust_env=False, timeout=20) as c:
            assert "口令登录" not in c.get(f"/r/{other}").text
            back = browser(c.get("/login/company", params={"then": f"/r/{other}"}).headers["location"], base)
            with httpx2.Client(trust_env=False, timeout=20) as victim:  # login CSRF: another browser cannot use this answer
                assert victim.get(back).status_code == 403
            assert c.get(back).status_code == 200
            field = lambda t, n: re.search(rf'name="{n}" value="([^"]*)"', t)[1]
            form = lambda t: {"csrf": field(t, "csrf"), "stamp": field(t, "stamp"), "answer": "approve", "word": "r.deploy"}
            t = c.get(f"/r/{other}").text
            assert c.post(f"/r/{other}", data=form(t), headers={"origin": base}).status_code == 303
            t = c.get(f"/r/{own}").text
            assert "你不能批准" in t and c.post(f"/r/{own}", data=form(t), headers={"origin": base}).status_code == 403
        with db() as d:
            assert dict(d.execute("SELECT id, status FROM gate_approvals")) == {other: "approved", own: "pending"}
    finally:
        server.should_exit = True


class Browser(OAuth):
    async def redirect_handler(self, authorization_url):
        self.asked = authorization_url
        threading.Thread(target=self.log_in, args=(authorization_url,), daemon=True).start()

    def log_in(self, url):
        back = browser(url, "http://localhost:")
        for _ in range(200):  # the client opens its own port after this handler, which can take a while on a busy computer
            try:
                return httpx2.get(back, trust_env=False)
            except httpx2.ConnectError:
                time.sleep(0.1)


async def test_a_real_mcp_client_finds_the_provider_and_logs_in(dex, setup, tmp_path, monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    seen, inner, p, q = [], FastMCP("inner"), port(), port()

    @inner.tool
    def list_releases() -> str:
        seen.append(get_http_headers(include={"authorization"}))
        return "release 42"
    aid = asset_intake.add({**CARD, "name": "mcp-hub"})
    asset_intake.approve(aid, "sec")
    secret = agent_identities.create("mcp-hub", aid, "sec", {"https://release.corp.example": ["release:read"]})
    (tmp_path / "c.yaml").write_text(yaml.safe_dump({
        "agent": "mcp-hub", "servers": {"release": {"url": f"http://127.0.0.1:{q}/mcp", "auth": "exchange", "audience": "https://release.corp.example"}},
        "tools": {"release.list": {"server": "release", "risk": "R0", "name": "list_releases", "scope": "release:read"}}}), "utf-8")
    setup(mcp={"resource": f"http://127.0.0.1:{p}/mcp", "audiences": ["mcp-client"]})
    hub = shared_mcp_gateway.Hub(shared_mcp_gateway.Catalog.load(tmp_path / "c.yaml"), secret)
    servers = [serve(inner.http_app(path="/mcp"), q), serve(shared_mcp_gateway.build(hub).http_app(path="/mcp"), p)]
    try:
        auth = Browser(client_id="mcp-client", callback_port=dex["callback"])  # knows only the address of the gateway
        async with Client(f"http://127.0.0.1:{p}/mcp", auth=auth) as c:
            assert [t.name for t in await c.list_tools()] == ["release_list"]
            assert "release 42" in (await c.call_tool("release_list", {})).content[0].text
            login = auth.context.current_tokens.access_token
            t = agent_identities.check(seen[-1]["authorization"][7:], "https://release.corp.example", "release:read")
            assert t["sub"] == "dev" and login not in json.dumps(seen) and auth.asked.startswith(dex["url"])
            leaves("dev")
            with pytest.raises(Exception):
                await c.call_tool("release_list", {})
        assert len(seen) == 1
    finally:
        for s in servers:
            s.should_exit = True


def test_a_kubernetes_service_account_is_an_agent(setup, tmp_path, monkeypatch):
    k3s = docker("run", "-d", "--rm", "--privileged", K3S, "server", "--disable", "traefik,servicelb,metrics-server,local-storage,coredns",
                 "--flannel-backend=none", "--disable-network-policy", "--snapshotter=native")
    kube = lambda *a: docker("exec", k3s, "kubectl", *a)
    try:
        for _ in range(90):
            if subprocess.run(["docker", "exec", k3s, "kubectl", "get", "serviceaccount", "default"], capture_output=True).returncode == 0:
                break
            time.sleep(1)
        kube("create", "namespace", "agents")
        for sa in ("coder", "other"):
            kube("create", "serviceaccount", sa, "-n", "agents")
        token = lambda sa="coder", aud="nonhuman-identity", ttl="10m": kube("create", "token", sa, "-n", "agents", "--audience", aud, "--duration", ttl)
        issuer = json.loads(kube("get", "--raw", "/.well-known/openid-configuration"))["issuer"]
        (tmp_path / "jwks.json").write_text(kube("get", "--raw", "/openid/v1/jwks"))
        (tmp_path / "w.yaml").write_text(yaml.safe_dump({"workload_issuers": [{"issuer": issuer, "jwks_file": "jwks.json"}]}))
        monkeypatch.setenv("COMPANY_LOGIN", str(tmp_path / "w.yaml"))
        assert not company_login.enabled() and company_login.check() == []
        aid = asset_intake.add({**CARD, "name": "coder", "owners": {"business": "biz", "technical": "dev"}})
        asset_intake.approve(aid, "sec")
        agent_identities.create("coder", aid, "dev", {"https://api.corp.example": ["read"]}, "service", secretless=True)
        agent_identities.bind_workload("coder", issuer, "nonhuman-identity", "system:serviceaccount:agents:coder", "sec")
        issue = lambda t: agent_identities.issue("coder", t, "https://api.corp.example", ["read"])
        good = token()
        assert agent_identities.check(issue(good), "https://api.corp.example", "read")["sub"] == "coder"
        for bad in (token("other"), token(aud=issuer), token(ttl="2h"), good[:-8] + "AAAAAAAA"):
            with pytest.raises(agent_identities.IdentityError):
                issue(bad)
        agent_identities.revoke_agent("coder", "test")
        with pytest.raises(agent_identities.IdentityError):
            issue(good)
    finally:
        docker("rm", "-f", k3s)
