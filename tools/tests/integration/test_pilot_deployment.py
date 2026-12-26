"""deploy/pilot as a whole, in Docker: Caddy with TLS, Dex as the company provider, the three services, an internal MCP server and an API.
Skipped unless TEST_PILOT_WHEELS names a folder with wheels of all dependencies
(pip download). The wheels of this project are built here, with uv. Port 443 of 127.0.0.1 must be free.

Passed on 2026-12-26 with Caddy 2.10, Dex 2.45.0 and Docker 29.10.2.
"""
import base64
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_PILOT_WHEELS"), reason="TEST_PILOT_WHEELS is not set")
TOOLS = Path(__file__).parents[2]
D = "pilot.test"


def sub(user):
    return base64.urlsafe_b64encode(b"\n" + bytes([len(user)]) + user.encode() + b"\x12\x05local").rstrip(b"=").decode()


HASH = "$2a$14$xGDLDXtGw6i.eUOVPCD0m.QmLVxRvhOX8vkFmGZQ8VsT6SK02kpV."  # of the word "password"


@pytest.fixture
def pilot(tmp_path):
    """The real compose file and Caddyfile with test names, plus the systems a company already has."""
    img, d = tmp_path / "img", tmp_path / "pilot"
    img.mkdir()
    shutil.copytree(os.environ["TEST_PILOT_WHEELS"], img / "wheels")
    subprocess.run(["uv", "build", "--all-packages", "--wheel", "-q", "-o", str(img / "wheels")], cwd=TOOLS, check=True, capture_output=True, timeout=120)
    shutil.copy(TOOLS / "tests/integration/pilot.Dockerfile", img / "Dockerfile")
    subprocess.run(["docker", "build", "-q", "-t", "security-tools-pilot-test", str(img)], check=True, capture_output=True, timeout=300)
    shutil.copytree(TOOLS / "deploy/pilot", d)
    os.chmod(tmp_path, 0o755)
    (d / "certs").mkdir(exist_ok=True), (d / "secrets").mkdir(exist_ok=True)
    (d / "secrets/mcp-hub").write_text("later")
    for f in (d / "config").iterdir():
        f.write_text(f.read_text("utf-8").replace("agents.corp.example", D).replace("corp.example", D), "utf-8")
    edit = lambda name, change: (d / "config" / name).write_text(yaml.safe_dump(change(yaml.safe_load((d / "config" / name).read_text("utf-8"))) or None), "utf-8")
    edit("company-login.yaml", lambda c: c["login"].update(issuer=f"https://login.{D}", person={"claim": "sub", "map": {sub(u): u for u in ("ann", "bob")}})
         or c["login"]["mcp"].update(audiences=["mcp-client"]) or c)
    edit("shared-mcp-gateway.yaml", lambda c: c["servers"]["release"].update(url=f"https://release.{D}/mcp") or c)
    edit("credential-proxy.yaml", lambda c: {"services": {"tickets": {
        "upstream": f"https://release.{D}", "secret": "vault://tickets/agent", "auth": {"type": "bearer"}, "private": True, "ca_file": "ca.crt",
        "agents": {"coding-agent": [{"methods": ["GET"], "path": "/api/issues"}]}}}})
    with (d / "Caddyfile").open("a") as f:
        f.write(f"login.{{$PILOT_DOMAIN}} {{\n import tls\n reverse_proxy 127.0.0.1:5556\n}}\nrelease.{{$PILOT_DOMAIN}} {{\n import tls\n reverse_proxy 127.0.0.1:9000\n}}\n")
    (d / "dex.yaml").write_text(yaml.safe_dump({
        "issuer": f"https://login.{D}", "storage": {"type": "memory"}, "web": {"http": "127.0.0.1:5556"}, "enablePasswordDB": True, "expiry": {"idTokens": "10m"},
        "oauth2": {"skipApprovalScreen": True, "passwordConnector": "local", "grantTypes": ["authorization_code", "password"]},
        "staticPasswords": [{"email": f"{u}@{D}", "hash": HASH, "username": u, "userID": u, "groups": [g]}
                            for u, g in (("ann", "all-staff"), ("bob", "dept-security"))],
        "staticClients": [{"id": "security-tools-web", "name": "Security tools", "secret": "web-secret-0123456789", "redirectURIs": [f"https://approve.{D}/login/callback"]},
                          {"id": "mcp-client", "name": "MCP", "secret": "mcp-secret-0123456789", "redirectURIs": ["http://localhost/cb"]}]}), "utf-8")
    (d / "test.yaml").write_text(yaml.safe_dump({"services": {
        "caddy": {"extra_hosts": [f"{n}.{D}:127.0.0.1" for n in ("approve", "mcp", "cred", "login", "release")]},
        "dex": {"image": "dexidp/dex:v2.45.0", "command": ["dex", "serve", "/dex.yaml"], "network_mode": "service:caddy", "volumes": ["./dex.yaml:/dex.yaml:ro"]},
        "release": {"image": "security-tools-pilot-test", "command": ["python", "/t.py", "serve"], "network_mode": "service:caddy",
                    "environment": {"SSL_CERT_FILE": "/config/ca.crt"},
                    "volumes": ["data:/data", "./config:/config:ro", f"{TOOLS}/tests/integration/pilot_inside.py:/t.py:ro"]}}}), "utf-8")
    env = {**os.environ, "PILOT_IMAGE": "security-tools-pilot-test", "PILOT_DOMAIN": D, "PILOT_CA_FILE": "/config/ca.crt", "COMPOSE_PROJECT_NAME": "security-tools-pilot-test"}

    def compose(*a, check=True):
        r = subprocess.run(["docker", "compose", "-f", "compose.yaml", "-f", "test.yaml", *a], cwd=d, env=env, capture_output=True, text=True, timeout=180)
        assert not check or r.returncode == 0, r.stderr[-500:] + compose("logs", "--no-log-prefix", "--tail", "15", "shared-mcp-gateway", "approvals", "credential-proxy", "release", check=False)
        return r.stdout
    compose.dir = d
    try:
        yield compose
    finally:
        compose("down", "-v", "-t", "2", check=False)


def test_pilot_from_login_to_kill_switch(pilot):
    inside = lambda *a: pilot("run", "--rm", "-T", "--no-deps", "release", "python", "/t.py", *a)
    pilot("up", "-d", "caddy", "dex")
    for _ in range(50):
        r = pilot("exec", "-T", "caddy", "cat", "/data/caddy/pki/authorities/local/root.crt", check=False)
        if "END CERTIFICATE" in r:
            break
        time.sleep(0.2)
    (pilot.dir / "config/ca.crt").write_text(r)
    secrets = json.loads(inside("seed").strip().splitlines()[-1])
    (pilot.dir / "secrets/mcp-hub").write_text(secrets["mcp-hub"])
    assert "0 个问题" in pilot("run", "--rm", "-T", "admin", "execution-isolation", "credential-proxy", "check", "/config/credential-proxy.yaml")
    pilot("up", "-d", "--no-build", "--wait")
    r = subprocess.run(["docker", "compose", "-p", "security-tools-pilot-test", "ps", "--format", "json"], capture_output=True, text=True).stdout
    ports = {(p["URL"], p["PublishedPort"]) for x in map(json.loads, r.splitlines()) for p in x["Publishers"] if p["PublishedPort"]}
    assert ports == {("127.0.0.1", 443)}
    token = subprocess.run(["docker", "compose", "-f", "compose.yaml", "-f", "test.yaml", "run", "--rm", "-T", "admin", "execution-isolation", "credential-proxy", "token", "coding-agent",
                            "--service", "tickets"], cwd=pilot.dir, input=secrets["coding-agent"], capture_output=True, text=True, timeout=60,
                           env={**os.environ, "PILOT_IMAGE": "security-tools-pilot-test", "PILOT_DOMAIN": D, "PILOT_CA_FILE": "/config/ca.crt",
                                "COMPOSE_PROJECT_NAME": "security-tools-pilot-test"}).stdout.strip()
    out = pilot("run", "--rm", "-T", "--no-deps", "release", "python", "/t.py", "check", token, check=False)
    assert out.strip().endswith("DONE"), out + pilot("run", "--rm", "-T", "admin", "tail", "-n", "5", "/data/audit.jsonl", check=False)
