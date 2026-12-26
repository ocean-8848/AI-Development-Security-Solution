"""K12 with real providers in Docker: Dex for people, Kubernetes (k3s) for workloads. Skipped unless TEST_COMPANY_LOGIN=1. The containers are
started here and removed at the end; k3s needs --privileged.

Passed on 2026-12-26 with Dex 2.45.0 and k3s 1.34.1.
"""
import base64
import json
import os
import re
import socket
import subprocess
import time
from html import unescape
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx2
import pytest
import yaml

from ai_asset_registry import asset_intake
from credential_management import credential_vault
from human_approval import reviewers
from nonhuman_identity import agent_identities, company_login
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
    p = port()
    url = f"http://127.0.0.1:{p}/dex"
    d = tmp_path_factory.mktemp("dex")
    (d / "config.yaml").write_text(yaml.safe_dump({
        "issuer": url, "storage": {"type": "memory"}, "web": {"http": "0.0.0.0:5556"}, "expiry": {"idTokens": "10m"}, "oauth2": {"skipApprovalScreen": True},
        "staticClients": [{"id": "company-web", "name": "Web", "secret": "web-secret-0123456789", "redirectURIs": ["http://localhost:9/cb"]}],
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
        yield {"url": url}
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
