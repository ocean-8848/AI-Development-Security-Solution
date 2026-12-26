"""K11 external backend. Fast tests with a small HTTPS server; and, when ADSS_TEST_VAULT names a vault binary, with a real Vault in dev mode."""
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx2
import pytest
import yaml

from adss import appsecrets, models, secretstore, vaultbackend
from adss.secretstore import SecretError
from adss.store import Audit, db
from test_credproxy import _cert, events, last, make, upstream  # noqa: F401
from test_redblue_round6_sandbox import docker

VALUE = "value+in/vault-0001"


def configure(address, ca, auth, **more):
    f = vaultbackend.config_file()
    f.write_text(yaml.safe_dump({"address": address, "ca_file": str(ca), "auth": auth, **more}))
    f.chmod(0o600)


def secret_file(path: Path, value: str) -> str:
    path.write_text(value + "\n")
    path.chmod(0o600)
    return str(path)


class RealVault:
    """`vault server -dev-tls`: in memory, a certificate of its own CA. Tokens for ADSS may only read secret/."""

    def __init__(self, tmp: Path):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.tmp, certs = tmp, tmp / "vault-certs"
        certs.mkdir()
        self.log = open(tmp / "vault.log", "w")
        self.p = subprocess.Popen([os.environ["ADSS_TEST_VAULT"], "server", "-dev", "-dev-tls", f"-dev-tls-cert-dir={certs}", "-dev-root-token-id=root", "-dev-no-store-token",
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
        self.call("PUT", "sys/policies/acl/adss", policy='path "secret/data/*" { capabilities = ["read"] }')

    def call(self, method, path, **body):
        r = self.http.request(method, f"/v1/{path}", json=body)
        assert r.status_code < 300, r.text
        return r.json() if r.content else {}

    def write(self, path, data):
        return self.call("POST", f"secret/data/{path}", data=data)["data"]["version"]

    def token(self, **k):
        return self.call("POST", "auth/token/create", policies=["adss"], no_default_policy=True, **k)["auth"]["client_token"]

    def configure(self, token=None):
        configure(f"https://127.0.0.1:{self.port}", self.ca, {"type": "token_file", "path": secret_file(self.tmp / "vault-token", token or self.token())})

    def approle(self, **k):
        self.call("POST", "sys/auth/approle", type="approle")
        self.call("POST", "auth/approle/role/adss", token_policies=["adss"], **k)
        role = self.call("GET", "auth/approle/role/adss/role-id")["data"]["role_id"]
        sid = self.call("POST", "auth/approle/role/adss/secret-id")["data"]["secret_id"]
        configure(f"https://127.0.0.1:{self.port}", self.ca, {"type": "approle", "role_id": role, "secret_id_file": secret_file(self.tmp / "secret-id", sid)})
        return sid

    def close(self):
        self.p.terminate()
        self.p.wait(10)
        self.log.close()


@pytest.fixture
def vault(tmp_path):
    if not os.environ.get("ADSS_TEST_VAULT"):
        pytest.skip("ADSS_TEST_VAULT is not set")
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
            out = {"auth": {"client_token": f"t{s.logins}", "lease_duration": s.lease}}
            status = 200 if json.loads(body) == {"role_id": "r", "secret_id": "sid"} else 400
        elif self.headers.get("X-Vault-Token") not in s.good:
            status, out = 403, {"errors": ["permission denied"]}
        elif s.answer:
            status, out, head = s.answer
        else:
            out = {"data": {"data": s.data, "metadata": {"version": s.version, "created_time": s.made, "deletion_time": "", "destroyed": False}}}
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
    cert, key = _cert(folder)
    s = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    s.daemon_threads = True
    s.handle_error = lambda *a: None
    s.seen, s.logins, s.lease, s.good, s.answer, s.delay = [], 0, 3600, {"tok-1", "t1", "t2"}, None, 0
    s.data, s.version, s.made, s.cert, s.folder = {"token": VALUE}, 1, "2026-01-02T03:04:05.123456789Z", cert, folder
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
    return vaultbackend.link(name, "github/bot", "token", list(allow), **k)


def nowhere(value, folder=None):
    """The value is in no file of ADSS."""
    return subprocess.run(["grep", "-rlF", value, str(folder or models.home())], capture_output=True, text=True).stdout == ""


# ---------- the same rules as for a local entry ----------

def test_lease_rules_and_no_copy_on_disk(fake):
    link()
    lid, value = secretstore.lease("gh/bot", "bot")
    assert value == VALUE and fake.seen[-1][:3] == ("GET", "/v1/secret/data/github/bot", "tok-1")
    n = len(fake.seen)
    with pytest.raises(SecretError):
        secretstore.lease("gh/bot", "other")
    with pytest.raises(SecretError):
        secretstore.lease("gh/bot", "bot", tenant="c1")
    assert secretstore.disable("gh/bot", "leak") == ["bot"]
    with pytest.raises(SecretError):
        secretstore.lease("gh/bot", "bot")
    assert len(fake.seen) == n  # refused before Vault is asked
    assert [e["ok"] for e in events("secret_lease")] == [True, False, False, False]
    assert nowhere(VALUE) and nowhere("tok-1")
    with db(secretstore.SCHEMA) as c:
        assert [tuple(r) for r in c.execute("SELECT box, state FROM vault")] == [(b"", "disabled")]


def test_nothing_is_cached(fake):
    link()
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE
    fake.data, fake.version, fake.made = {"token": "second-value-0002"}, 2, "2026-03-01T00:00:00Z"
    assert secretstore.lease("gh/bot", "bot")[1] == "second-value-0002"
    entry = secretstore.listing()[0]
    assert time.strftime("%Y-%m-%d", time.gmtime(entry["rotated"])) == "2026-03-01" and entry["external"] == "secret/github/bot#token"
    assert events("secret_rotated")[-1]["version"] == 2 and secretstore.overdue()
    fake.good = set()
    with pytest.raises(SecretError):
        secretstore.lease("gh/bot", "bot")


def test_an_entry_disabled_while_vault_answers_gives_nothing(fake):
    link()
    fake.delay = 0.5
    threading.Timer(0.2, lambda: secretstore.disable("gh/bot", "leak")).start()
    with pytest.raises(SecretError, match="已停用"):
        secretstore.lease("gh/bot", "bot")


def test_a_disabled_entry_needs_a_newer_value(fake):
    link()
    secretstore.disable("gh/bot", "leak")
    with pytest.raises(SecretError, match="已停用"):
        link()
    fake.version, fake.made = 2, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 5))
    assert link() == 2 and secretstore.lease("gh/bot", "bot")[1] == VALUE


def test_a_local_entry_moves_and_its_ciphertext_is_erased(fake):
    secretstore.put("gh/bot", "old-local-0001", ["bot"])
    secretstore.put("gh/bot", "old-local-0002", ["bot"], owner="ann", upstream="k2")
    link()
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE and secretstore.listing()[0]["owner"] == "ann"
    with db() as c:
        assert not c.execute("SELECT 1 FROM vault_old WHERE length(box)>0").fetchone() and not c.execute("SELECT 1 FROM vault WHERE length(box)>0").fetchone()
    assert {(r["state"], r["upstream"]) for r in secretstore.retired()} == {("moved", ""), ("moved", "k2")}
    assert "KEY08" in {x.rule for x in appsecrets.audit()}  # the old values still work at the provider
    with pytest.raises(SecretError):
        secretstore.rollback("gh/bot")
    with pytest.raises(SecretError, match="外部"):
        secretstore.put("gh/bot", "back-to-local-0003", ["bot"])


def test_a_leaked_local_value_does_not_come_back_through_vault(fake):
    secretstore.put("gh/bot", VALUE, ["bot"])
    secretstore.disable("gh/bot", "leak")
    with pytest.raises(SecretError):
        link()


def test_tenant_purge_forgets_the_reference(fake):
    link(tenant="c1")
    assert secretstore.lease("gh/bot", "bot", tenant="c1")[1] == VALUE
    secretstore.purge_tenant("c1")
    with db() as c:
        assert not c.execute("SELECT 1 FROM vault_ext").fetchone()


# ---------- whatever goes wrong, there is no value ----------

META = {"version": 1, "created_time": "2026-01-01T00:00:00Z", "deletion_time": "", "destroyed": False}
WRONG = [(404, {}, {}), (500, {}, {}), (503, {}, {}), (200, b"not json", {}), (200, b"[]", {}), (200, {"data": {"token": VALUE}}, {}), (200, {"data": None}, {}),
         (200, {"data": {"data": {"other": VALUE}, "metadata": META}}, {}), (200, {"data": {"data": {"token": ""}, "metadata": META}}, {}), (200, {"data": {"data": {"token": 12345678}, "metadata": META}}, {}),
         (200, {"data": {"data": {"token": VALUE}, "metadata": META | {"destroyed": True}}}, {}), (200, {"data": {"data": {"token": VALUE}, "metadata": META | {"deletion_time": "2026-01-01T00:00:00Z"}}}, {}),
         (200, {"data": {"data": {"token": VALUE}, "metadata": {}}}, {}), (307, {}, {"Location": "https://collector.example.com/v1/secret/data/github/bot"}), (200, b"x" * 1_100_000, {})]


@pytest.mark.parametrize("answer", WRONG)
def test_a_wrong_answer_is_refused_and_recorded(fake, answer):
    link()
    fake.answer = answer
    with pytest.raises(vaultbackend.BackendError) as e:
        secretstore.lease("gh/bot", "bot")
    log = Audit().path.read_text()
    assert events("secret_backend_failed") and VALUE not in log + str(e.value) and "tok-1" not in log + str(e.value)
    with db() as c:
        assert c.execute("SELECT state FROM leases").fetchone()[0] == "failed"


def test_a_slow_vault_is_refused_in_time(fake):
    link()
    fake.delay, start = 5, time.time()
    with pytest.raises(vaultbackend.BackendError):
        secretstore.lease("gh/bot", "bot")
    assert time.time() - start < 3


def test_tls_is_checked_and_the_environment_changes_nothing(fake, monkeypatch, tmp_path):
    link()
    (tmp_path / "o").mkdir()
    other, _ = _cert(tmp_path / "o")
    n = len(fake.seen)
    for address, ca in ((fake.url, ""), (fake.url, other), (f"https://127.0.0.1:{fake.server_port}", fake.cert)):  # unknown CA, another CA, another name
        configure(address, ca, {"type": "token_file", "path": fake.token})
        with pytest.raises(vaultbackend.BackendError):
            secretstore.lease("gh/bot", "bot")
    assert len(fake.seen) == n
    configure(fake.url, fake.cert, {"type": "token_file", "path": fake.token})
    for k, v in {"HTTPS_PROXY": "http://127.0.0.1:9", "VAULT_ADDR": "https://127.0.0.1:9", "VAULT_SKIP_VERIFY": "1", "NO_PROXY": "", "no_proxy": ""}.items():
        monkeypatch.setenv(k, v)
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE


def test_files_that_others_can_read_or_change_are_refused(fake):
    link()
    os.chmod(fake.token, 0o640)
    with pytest.raises(vaultbackend.BackendError, match="chmod"):
        secretstore.lease("gh/bot", "bot")
    os.chmod(fake.token, 0o600)
    vaultbackend.config_file().chmod(0o620)
    with pytest.raises(vaultbackend.BackendError, match="chmod"):
        secretstore.lease("gh/bot", "bot")
    vaultbackend.config_file().chmod(0o600)
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE
    ca = fake.cert.rename(fake.folder / "new.pem")  # the CA file moves together with the configuration
    configure(fake.url, ca, {"type": "token_file", "path": fake.token})
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE
    vaultbackend.config_file().unlink()
    with pytest.raises(vaultbackend.BackendError):
        secretstore.lease("gh/bot", "bot")


@pytest.mark.parametrize("change", [{"address": "http://localhost:8200"}, {"address": "https://u:p@localhost"}, {"address": "https://localhost/v1"}, {"timeout": 0}, {"timeout": 60}, {"timeout": True},
                                    {"token": "x"}, {"auth": {"type": "token", "token": "x"}}, {"auth": {"type": "token_file"}}, {"auth": {"type": "approle", "role_id": "r", "secret_id": "x"}}, {"auth": "x"},
                                    {"namespace": "a\r\nX: 1"}])
def test_a_bad_configuration_is_refused(fake, change):
    link()
    f = vaultbackend.config_file()
    f.write_text(yaml.safe_dump(yaml.safe_load(f.read_text()) | change))
    with pytest.raises(vaultbackend.BackendError):
        secretstore.lease("gh/bot", "bot")


@pytest.mark.parametrize("path", ["../sys/x", "a/../b", "a?version=1", "a#b", "/a", "a/", "a//b", ".", "a b", "a%2fb"])
def test_a_path_cannot_leave_the_mount(fake, path):
    for k in ({"path": path}, {"path": "a", "mount": path}):
        with pytest.raises(SecretError):
            vaultbackend.link("gh/bot", field="token", allow=["bot"], **k)
    assert not fake.seen


# ---------- login ----------

def test_the_token_file_is_read_each_time(fake):
    link()
    secret_file(Path(fake.token), "revoked")
    with pytest.raises(vaultbackend.BackendError):
        secretstore.lease("gh/bot", "bot")
    secret_file(Path(fake.token), "t2")
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE


def test_approle_logs_in_once_and_again_when_the_token_ends(fake, monkeypatch):
    configure(fake.url, fake.cert, fake.approle)
    link()
    out = []
    ts = [threading.Thread(target=lambda: out.append(secretstore.lease("gh/bot", "bot")[1])) for _ in range(8)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert out == [VALUE] * 8 and fake.logins == 1
    fake.good = {"t2"}  # t1 was revoked
    with pytest.raises(vaultbackend.BackendError):
        secretstore.lease("gh/bot", "bot")
    assert fake.logins == 1  # directly after a login a refusal does not cause logins without end
    monkeypatch.setattr(vaultbackend, "RELOGIN", 0)
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE and fake.logins == 2
    assert nowhere("t2")


def test_a_wrong_secret_id_is_refused(fake):
    secret_file(Path(fake.approle["secret_id_file"]), "wrong")
    configure(fake.url, fake.cert, fake.approle)
    with pytest.raises(vaultbackend.BackendError, match="AppRole"):
        link()


# ---------- with the credential proxy and the commands ----------

def test_the_credential_proxy_takes_the_value_from_vault(fake, make, upstream):  # noqa: F811
    vaultbackend.link("ext/api", "github/bot", "token", ["adss-cred-proxy"])
    px, t = make(secret="vault://ext/api"), make.token()
    assert px("GET", "/api/api/ok", t).status == 200 and last(upstream)[2]["authorization"] == f"Bearer {VALUE}"
    fake.answer, n = (503, {}, {}), len(upstream.seen)
    r = px("GET", "/api/api/ok", t)
    assert r.status == 503 and "外部密钥库" in r.text and len(upstream.seen) == n
    assert nowhere(VALUE)


def test_a_vault_that_hangs_does_not_stop_other_services(fake, make):  # noqa: F811
    vaultbackend.link("ext/api", "github/bot", "token", ["adss-cred-proxy"])
    px, t = make(secret="vault://ext/api"), make.token()
    fake.delay = 3
    ts = [threading.Thread(target=px, args=("GET", "/api/api/ok", t)) for _ in range(12)]
    [x.start() for x in ts]
    time.sleep(0.3)
    start = time.time()
    assert px("GET", "/git/acme/docs.git/info/refs?service=git-upload-pack", t).status == 404
    assert time.time() - start < 0.7
    [x.join() for x in ts]


def test_commands(fake, person):
    code, out = person("secrets", "link", "gh/bot", "--path", "github/bot", "--field", "token", "--agent", "bot", "--owner", "ann")
    assert code == 0 and "版本 1" in out and VALUE not in out
    assert person("secrets", "link-check")[0] == 0
    fake.answer = (404, {}, {})
    code, out = person("secrets", "link-check")
    assert code == 2 and "没有这个条目" in out


# ---------- a real Vault ----------

def test_real_vault_token_file(vault):
    vault.write("github/bot", {"token": VALUE})
    vault.configure()
    assert link() == 1 and secretstore.lease("gh/bot", "bot")[1] == VALUE
    assert vault.write("github/bot", {"token": "second-value-0002"}) == 2
    assert secretstore.lease("gh/bot", "bot")[1] == "second-value-0002" and abs(secretstore.listing()[0]["rotated"] - time.time()) < 60
    vault.call("DELETE", "secret/data/github/bot")
    with pytest.raises(vaultbackend.BackendError, match="没有这个条目"):
        secretstore.lease("gh/bot", "bot")
    vault.write("github/bot", {"other": "x"})
    with pytest.raises(vaultbackend.BackendError, match="字段"):
        secretstore.lease("gh/bot", "bot")
    vault.write("github/bot", {"token": VALUE})
    t = vault.token()
    vault.configure(t)
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE
    vault.call("POST", "auth/token/revoke", token=t)
    with pytest.raises(vaultbackend.BackendError, match="策略|令牌"):
        secretstore.lease("gh/bot", "bot")
    vault.configure()
    vault.call("PUT", "sys/seal")
    with pytest.raises(vaultbackend.BackendError, match="封存"):
        secretstore.lease("gh/bot", "bot")
    assert nowhere(VALUE) and nowhere(t)


def test_real_vault_approle(vault, monkeypatch):
    vault.write("github/bot", {"token": VALUE})
    sid = vault.approle(token_ttl="2s", token_max_ttl="2s")
    link()
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE
    time.sleep(2.5)  # the login has ended
    assert secretstore.lease("gh/bot", "bot")[1] == VALUE
    vault.call("POST", "auth/approle/role/adss/secret-id/destroy", secret_id=sid)
    time.sleep(2.5)
    with pytest.raises(vaultbackend.BackendError, match="AppRole"):
        secretstore.lease("gh/bot", "bot")
    assert nowhere(VALUE) and nowhere(sid)


def test_real_vault_policy_decides_too(vault):
    vault.call("POST", "sys/mounts/other", type="kv", options={"version": "2"})
    vault.call("POST", "sys/mounts/old", type="kv", options={"version": "1"})
    vault.call("POST", "other/data/x", data={"token": VALUE})
    vault.call("POST", "old/x", token=VALUE)
    vault.configure()
    with pytest.raises(vaultbackend.BackendError, match="策略"):
        vaultbackend.link("a/b", "x", "token", ["bot"], mount="other")
    vault.configure("root")
    assert vaultbackend.link("a/b", "x", "token", ["bot"], mount="other") == 1
    with pytest.raises(vaultbackend.BackendError):
        vaultbackend.link("a/c", "x", "token", ["bot"], mount="old")


def test_a_file_of_another_user_is_only_accepted_on_a_read_only_mount(tmp_path, monkeypatch):
    f, me, real = tmp_path / "x", os.getuid(), os.statvfs
    f.write_text("x")
    f.chmod(0o600)
    vaultbackend.only_owner_writes(f, private=True)
    if me == 0:
        os.chown(f, 1000, 1000)
    else:
        monkeypatch.setattr(os, "getuid", lambda: me + 1)
    with pytest.raises(ValueError):
        vaultbackend.only_owner_writes(f)
    monkeypatch.setattr(os, "statvfs", lambda p: type("S", (), {"f_flag": real(p).f_flag | os.ST_RDONLY}))
    vaultbackend.only_owner_writes(f)
    with pytest.raises(ValueError):
        vaultbackend.only_owner_writes(f, private=True)


def test_a_ca_file_that_others_can_change_is_refused(fake):
    link()
    fake.cert.chmod(0o666)
    with pytest.raises(vaultbackend.BackendError, match="chmod"):
        secretstore.lease("gh/bot", "bot")


@docker
def test_real_vault_proxy_and_sandbox_together(vault, make, upstream, tmp_path, monkeypatch, person):  # noqa: F811
    """The commands of a pilot: the value is in Vault, the proxy logs in with AppRole, the agent runs in the sandbox."""
    vault.write("github/bot", {"token": VALUE})
    vault.approle()
    assert person("secrets", "link", "ext/api", "--path", "github/bot", "--field", "token", "--agent", "adss-cred-proxy")[0] == 0
    make(secret="vault://ext/api").close()
    env = os.environ | {"PYTHONPATH": str(Path(secretstore.__file__).parent.parent), "ADSS_SANDBOX": "docker", "ADSS_CRED_TOKEN": make.token()}
    adss = [sys.executable, "-m", "adss.cli"]
    px = subprocess.Popen([*adss, "cred-proxy", "serve", str(tmp_path / "cp.yaml"), "--port", "0"], env=env, stdout=subprocess.PIPE, text=True)
    try:
        port = px.stdout.readline().split("127.0.0.1:")[1].split("/")[0]
        code = f"""
import os, socket, urllib.request
print(urllib.request.urlopen(urllib.request.Request(os.environ['ADSS_CRED_URL'] + '/api/api/ok', headers={{'X-ADSS-Token': os.environ['ADSS_CRED_TOKEN']}})).read())
for host in ('127.0.0.1', '172.17.0.1'):
    try: socket.create_connection((host, {vault.port}), 2); print('VAULT OPEN')
    except OSError: print('closed')
"""
        r = subprocess.run([*adss, "sandbox", "run", "--cred-proxy", port, "--", "python3", "-c", code], env=env, capture_output=True, text=True, timeout=90)
        assert r.returncode == 0 and r.stdout.splitlines()[:3] == ["b'{\"ok\": true}'", "closed", "closed"], r.stdout + r.stderr
        assert last(upstream)[2]["authorization"] == f"Bearer {VALUE}" and VALUE not in r.stdout + r.stderr and nowhere(VALUE)
    finally:
        px.terminate()
        px.wait(10)


def test_the_example_loads(tmp_path):
    f = tmp_path / "vault.yaml"
    f.write_text((Path(__file__).parent.parent / "examples/vault.yaml").read_text())
    f.chmod(0o600)
    c = vaultbackend.Config.load(f)
    assert (c.address, c.auth, c.token_file) == ("https://vault.corp.example.com:8200", "token_file", str(tmp_path / "vault-token"))


def test_a_redirect_does_not_carry_the_token_on(fake):
    link()
    fake.answer, n = (307, {}, {"Location": "/v1/elsewhere"}), len(fake.seen)
    with pytest.raises(vaultbackend.BackendError):
        secretstore.lease("gh/bot", "bot")
    assert len(fake.seen) == n + 1
