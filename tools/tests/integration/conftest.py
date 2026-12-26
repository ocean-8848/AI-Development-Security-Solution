"""The credential proxy between an agent and a real HTTPS server on this machine, for the tests of the tools that work together there."""
import asyncio
import http.client
import socket
import threading
import time

import pytest
import yaml

from ai_asset_registry import asset_intake
from credential_management import credential_vault
from execution_isolation import credential_proxy
from inspection_runtime.state_store import Audit
from nonhuman_identity import agent_identities
from tool_testing import https_service
from tool_testing.answers import REASONS
from tool_testing.people import seed

CARD = {"type": "agent", "name": "coder", "owners": {"business": "biz", "technical": "dev"}, "max_data_level": "L3", "max_operation_level": "R2", "public": False, "reasons": REASONS,
        "affects_people_or_money": False, "in_business_process": True, "local_mcp": False, "reads_t4": True, "policy_gateway": True, "kill_switch": "tool-gateway policy kill"}


class Client:
    """The proxy in a thread, and one HTTP/1.1 connection for each request."""

    def __init__(self, services, only="", path=None):
        self.app = credential_proxy.App(services, only)
        self.sock = credential_proxy.listen(path=path)
        self.path, self.port = path, 0 if path else self.sock.getsockname()[1]
        self.server = credential_proxy.server(self.app)
        self.thread = threading.Thread(target=lambda: asyncio.run(self.server.serve(sockets=[self.sock])), daemon=True)
        self.thread.start()
        while not self.server.started:
            time.sleep(0.01)

    def close(self):
        self.server.should_exit = self.server.force_exit = True
        self.thread.join(10)

    def __call__(self, method, target, token="", body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        h = {"X-ADSS-Token": token} if token else {}
        c.request(method, target, body, h | (headers or {}))
        r = c.getresponse()
        r.text = r.read().decode("utf-8", "replace")
        c.close()
        return r

    def raw(self, data: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            s.sendall(data)
            out = b""
            while x := s.recv(65536):
                out += x
            return out


@pytest.fixture
def upstream(tmp_path):
    with https_service.serving(tmp_path) as s:
        yield s


API = [{"methods": ["GET", "POST"], "path": "/api/*", "query": {"page": "*", "state": ["open", "closed"]}}, {"methods": ["GET"], "path": "/files/pub/**"}]


@pytest.fixture
def make(upstream, tmp_path):
    """make(…) starts a proxy. The agent `coder` may use the services `api` and `git`; `other` is for somebody else. make.token() is what the agent holds."""
    for pid, role in (("sec", "security"), ("biz", "business"), ("dev", "employee")):
        seed(pid, pid, role, "010-1", "correct horse battery")
    credential_vault.put("test/api", https_service.SECRET, [credential_proxy.AUDIENCE])
    aid = asset_intake.add(CARD)
    asset_intake.approve(aid, "sec")
    go_secret = agent_identities.create("coder", aid, "dev", {credential_proxy.AUDIENCE: ["use:api", "use:git", "use:other"], "elsewhere": ["use:api"]}, "service")
    running = []

    def go(only="", path=None, rules=API, **more):
        base = {"upstream": f"https://localhost:{upstream.server_port}", "secret": "vault://test/api", "private": True, "ca_file": str(upstream.cert)}
        f = tmp_path / "cp.yaml"
        f.write_text(yaml.safe_dump({"services": {
            "api": base | {"agents": {"coder": rules}} | more,
            "git": base | {"auth": {"type": "basic", "user": "x-access-token"},
                           "agents": {"coder": [{"git": "/acme/shop.git", "access": "write"}, {"git": "/acme/docs.git"}]}},
            "other": base | {"agents": {"somebody-else": API}}}}))
        running.append(Client(credential_proxy.load(f), only, path))
        return running[-1]
    go.token = lambda *names, aud=credential_proxy.AUDIENCE: agent_identities.issue("coder", go_secret, aud, [f"use:{n}" for n in names or ("api", "git", "other")])
    go.secret, go.rules = go_secret, API
    yield go
    for r in running:
        r.close()


@pytest.fixture
def events():
    def read(name="cred_proxy"):
        time.sleep(0.15)  # the event is written just after the answer
        return [e for e in Audit().read() if e["event"] == name]
    return read
