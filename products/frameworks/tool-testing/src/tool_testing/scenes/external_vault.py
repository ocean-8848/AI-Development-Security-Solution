"""A small server that answers like HashiCorp Vault, and a real Vault in dev mode when TEST_VAULT_BINARY names the program."""
import json
import os
import socket
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx2
import pytest
import yaml

from credential_management import credential_vault, external_vault
from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit
from tool_testing.https_service import certificate

VALUE = "value+in/vault-0001"
TOKEN = "approle-token-000"  # then the number of the login. Long, because nowhere() also reads random bytes


def events(name):
    return [e for e in Audit().read() if e["event"] == name]


def configure(address, ca, auth, **more):
    f = external_vault.config_file()
    f.write_text(yaml.safe_dump({"address": address, "ca_file": str(ca), "auth": auth, **more}))
    f.chmod(0o600)


def secret_file(path: Path, value: str) -> str:
    path.write_text(value + "\n")
    path.chmod(0o600)
    return str(path)


class RealVault:
    """`vault server -dev-tls`: in memory, a certificate of its own CA. The tokens for our tool may only read secret/."""

    def __init__(self, tmp: Path):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.tmp, certs = tmp, tmp / "vault-certs"
        certs.mkdir()
        self.log = open(tmp / "vault.log", "w")
        self.p = subprocess.Popen([os.environ["TEST_VAULT_BINARY"], "server", "-dev", "-dev-tls", f"-dev-tls-cert-dir={certs}", "-dev-root-token-id=root", "-dev-no-store-token",
                                   f"-dev-listen-address=127.0.0.1:{self.port}"], env={"HOME": str(tmp), "PATH": os.environ["PATH"]}, stdout=self.log, stderr=self.log)
        self.ca, end = certs / "vault-ca.pem", time.time() + 30
        while True:
            try:
                self.http = httpx2.Client(base_url=f"https://127.0.0.1:{self.port}", verify=ssl.create_default_context(cafile=str(self.ca)), trust_env=False, headers={"X-Vault-Token": "root"})
                if self.http.get("/v1/sys/health").status_code == 200 and self.http.get("/v1/secret/config").status_code == 200:
                    break
            except (OSError, httpx2.HTTPError):
                pass
            assert time.time() < end and self.p.poll() is None, (tmp / "vault.log").read_text()[-2000:]
            time.sleep(0.1)
        self.call("PUT", "sys/policies/acl/reader", policy='path "secret/data/*" { capabilities = ["read"] }')

    def call(self, method, path, **body):
        r = self.http.request(method, f"/v1/{path}", json=body)
        assert r.status_code < 300, r.text
        return r.json() if r.content else {}

    def write(self, path, data):
        return self.call("POST", f"secret/data/{path}", data=data)["data"]["version"]

    def token(self, **k):
        return self.call("POST", "auth/token/create", policies=["reader"], no_default_policy=True, **k)["auth"]["client_token"]

    def configure(self, token=None):
        configure(f"https://127.0.0.1:{self.port}", self.ca, {"type": "token_file", "path": secret_file(self.tmp / "vault-token", token or self.token())})

    def approle(self, **k):
        self.call("POST", "sys/auth/approle", type="approle")
        self.call("POST", "auth/approle/role/reader", token_policies=["reader"], **k)
        role = self.call("GET", "auth/approle/role/reader/role-id")["data"]["role_id"]
        sid = self.call("POST", "auth/approle/role/reader/secret-id")["data"]["secret_id"]
        configure(f"https://127.0.0.1:{self.port}", self.ca, {"type": "approle", "role_id": role, "secret_id_file": secret_file(self.tmp / "secret-id", sid)})
        return sid

    def close(self):
        self.p.terminate()
        self.p.wait(10)
        self.log.close()


@pytest.fixture
def vault(tmp_path):
    if not os.environ.get("TEST_VAULT_BINARY"):
        pytest.skip("TEST_VAULT_BINARY is not set")
    v = RealVault(tmp_path)
    yield v
    v.close()


class Fake(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _any(self):
        s = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        s.seen.append((self.command, self.path, self.headers.get("X-Vault-Token"), body))
        time.sleep(s.delay)
        status, out, head = 200, {}, {}
        if self.path.endswith("/login"):
            s.logins += 1
            out = {"auth": {"client_token": f"{TOKEN}{s.logins}", "lease_duration": s.lease}}
            status = 200 if json.loads(body) == {"role_id": "r", "secret_id": "sid"} else 400
        elif self.headers.get("X-Vault-Token") not in s.good:
            status, out = 403, {"errors": ["permission denied"]}
        elif s.answer:
            status, out, head = s.answer
        else:
            asked = int(self.path.partition("?version=")[2] or s.version)
            data, made = (s.data, s.made) if asked == s.version else s.older.get(asked, (None, ""))
            status, out = 200 if data is not None else 404, {"data": {"data": data, "metadata": {"version": asked, "created_time": made, "deletion_time": "" if data is not None else made, "destroyed": False}}}
            if not made:  # Vault never had this version, or dropped it. A deleted one comes with its number, also as 404
                out = {"errors": []}
        raw = out if isinstance(out, bytes) else json.dumps(out).encode()
        self.send_response(status)
        for k, v in ({"Content-Length": str(len(raw))} | head).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)
    do_GET = do_POST = _any


@pytest.fixture
def fake(tmp_path):
    folder = tmp_path / "fv"
    folder.mkdir()
    cert, key = certificate(folder)
    s = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    s.daemon_threads = True
    s.handle_error = lambda *a: None
    s.seen, s.logins, s.lease, s.good, s.answer, s.delay = [], 0, 3600, {"tok-1", f"{TOKEN}1", f"{TOKEN}2"}, None, 0
    s.data, s.version, s.made, s.cert, s.folder = {"token": VALUE}, 1, "2026-01-02T03:04:05.123456789Z", cert, folder
    s.older = {}  # version: (data, time), what Vault still has of the versions before
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    s.url = f"https://localhost:{s.server_port}"
    s.token = secret_file(folder / "token", "tok-1")
    s.approle = {"type": "approle", "role_id": "r", "secret_id_file": secret_file(folder / "sid", "sid")}
    threading.Thread(target=s.serve_forever, args=(0.05,), daemon=True).start()
    configure(s.url, cert, {"type": "token_file", "path": s.token}, timeout=1)
    yield s
    s.shutdown()
    s.server_close()


def link(name="gh/bot", allow=("bot",), **k):
    return credential_vault.link_external(name, "github/bot", "token", list(allow), **k)


def nowhere(value, folder=None):
    """The value is in no file of the state directory."""
    return subprocess.run(["grep", "-rlF", value, str(folder or home())], capture_output=True, text=True).stdout == ""
