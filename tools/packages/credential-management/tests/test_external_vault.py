"""K11 external backend. Fast tests with a small HTTPS server; and, when TEST_VAULT_BINARY names a vault binary, with a real Vault in dev mode."""
import datetime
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
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from credential_management import application_key_audit, credential_vault, external_vault
from credential_management.credential_vault import SecretError
from human_approval import reviewers
from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit, db
from tool_testing.people import signed_out, somebody

VALUE = "value+in/vault-0001"


def _cert(folder: Path, name: str = "localhost") -> tuple[Path, Path]:
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc)
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False).add_extension(x509.BasicConstraints(True, None), True)
            .sign(key, hashes.SHA256()))
    c, k = folder / f"{name}.pem", folder / f"{name}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return c, k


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
    return credential_vault.link_external(name, "github/bot", "token", list(allow), **k)


def nowhere(value, folder=None):
    """The value is in no file of the state directory."""
    return subprocess.run(["grep", "-rlF", value, str(folder or home())], capture_output=True, text=True).stdout == ""


# ---------- the same rules as for a local entry ----------

def test_lease_rules_and_no_copy_on_disk(fake):
    link()
    lid, value = credential_vault.lease("gh/bot", "bot")
    assert value == VALUE and fake.seen[-1][:3] == ("GET", "/v1/secret/data/github/bot", "tok-1")
    n = len(fake.seen)
    with pytest.raises(SecretError):
        credential_vault.lease("gh/bot", "other")
    with pytest.raises(SecretError):
        credential_vault.lease("gh/bot", "bot", tenant="c1")
    assert credential_vault.disable("gh/bot", "leak") == ["bot"]
    with pytest.raises(SecretError):
        credential_vault.lease("gh/bot", "bot")
    assert len(fake.seen) == n  # refused before Vault is asked
    assert [e["ok"] for e in events("secret_lease")] == [True, False, False, False]
    assert nowhere(VALUE) and nowhere("tok-1")
    with db(credential_vault.SCHEMA) as c:
        assert [tuple(r) for r in c.execute("SELECT box, state FROM vault")] == [(b"", "disabled")]


def test_nothing_is_cached(fake):
    link()
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE
    fake.data, fake.version, fake.made = {"token": "second-value-0002"}, 2, "2026-03-01T00:00:00Z"
    assert credential_vault.lease("gh/bot", "bot")[1] == "second-value-0002"
    entry = credential_vault.listing()[0]
    assert time.strftime("%Y-%m-%d", time.gmtime(entry["rotated"])) == "2026-03-01" and entry["external"] == "secret/github/bot#token"
    assert events("secret_rotated")[-1]["version"] == 2 and credential_vault.overdue()
    fake.good = set()
    with pytest.raises(SecretError):
        credential_vault.lease("gh/bot", "bot")


def test_an_entry_disabled_while_vault_answers_gives_nothing(fake):
    link()
    fake.delay = 0.5
    threading.Timer(0.2, lambda: credential_vault.disable("gh/bot", "leak")).start()
    with pytest.raises(SecretError, match="已停用"):
        credential_vault.lease("gh/bot", "bot")


def test_a_disabled_entry_needs_a_newer_value(fake):
    link()
    credential_vault.disable("gh/bot", "leak")
    with pytest.raises(SecretError, match="已停用"):
        link()
    fake.version, fake.made = 2, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 5))
    assert link() == 2 and credential_vault.lease("gh/bot", "bot")[1] == VALUE


def test_a_local_entry_moves_and_its_ciphertext_is_erased(fake):
    credential_vault.put("gh/bot", "old-local-0001", ["bot"])
    credential_vault.put("gh/bot", "old-local-0002", ["bot"], owner="ann", upstream="k2")
    link()
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE and credential_vault.listing()[0]["owner"] == "ann"
    with db() as c:
        assert not c.execute("SELECT 1 FROM vault_old WHERE length(box)>0").fetchone() and not c.execute("SELECT 1 FROM vault WHERE length(box)>0").fetchone()
    assert {(r["state"], r["upstream"]) for r in credential_vault.retired()} == {("moved", ""), ("moved", "k2")}
    assert "KEY08" in {x.rule for x in application_key_audit.audit()}  # the old values still work at the provider
    with pytest.raises(SecretError):
        credential_vault.rollback("gh/bot")
    with pytest.raises(SecretError, match="外部"):
        credential_vault.put("gh/bot", "back-to-local-0003", ["bot"])


def test_a_leaked_local_value_does_not_come_back_through_vault(fake):
    credential_vault.put("gh/bot", VALUE, ["bot"])
    credential_vault.disable("gh/bot", "leak")
    with pytest.raises(SecretError):
        link()


def test_tenant_purge_forgets_the_reference(fake):
    link(tenant="c1")
    assert credential_vault.lease("gh/bot", "bot", tenant="c1")[1] == VALUE
    credential_vault.purge_tenant("c1")
    with db() as c:
        assert not c.execute("SELECT 1 FROM vault_external").fetchone()


def test_a_reference_is_registered_by_a_person(fake, monkeypatch):
    signed_out(monkeypatch)
    with pytest.raises(reviewers.PeopleError):
        link()
    assert not fake.seen and credential_vault.listing() == []


def test_no_lease_inside_a_transaction(fake):
    link()
    with db(), pytest.raises(SecretError, match="事务"):  # the shared state would stay locked while Vault answers
        credential_vault.lease("gh/bot", "bot")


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
    with pytest.raises(external_vault.BackendError) as e:
        credential_vault.lease("gh/bot", "bot")
    log = Audit().path.read_text()
    assert events("secret_backend_failed") and VALUE not in log + str(e.value) and "tok-1" not in log + str(e.value)
    with db() as c:
        assert c.execute("SELECT state FROM leases").fetchone()[0] == "failed"


def test_a_slow_vault_is_refused_in_time(fake):
    link()
    fake.delay, start = 5, time.time()
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")
    assert time.time() - start < 3


def test_tls_is_checked_and_the_environment_changes_nothing(fake, monkeypatch, tmp_path):
    link()
    (tmp_path / "o").mkdir()
    other, _ = _cert(tmp_path / "o")
    n = len(fake.seen)
    for address, ca in ((fake.url, ""), (fake.url, other), (f"https://127.0.0.1:{fake.server_port}", fake.cert)):  # unknown CA, another CA, another name
        configure(address, ca, {"type": "token_file", "path": fake.token})
        with pytest.raises(external_vault.BackendError):
            credential_vault.lease("gh/bot", "bot")
    assert len(fake.seen) == n
    configure(fake.url, fake.cert, {"type": "token_file", "path": fake.token})
    for k, v in {"HTTPS_PROXY": "http://127.0.0.1:9", "VAULT_ADDR": "https://127.0.0.1:9", "VAULT_SKIP_VERIFY": "1", "NO_PROXY": "", "no_proxy": ""}.items():
        monkeypatch.setenv(k, v)
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE


def test_files_that_others_can_read_or_change_are_refused(fake):
    link()
    os.chmod(fake.token, 0o640)
    with pytest.raises(external_vault.BackendError, match="chmod"):
        credential_vault.lease("gh/bot", "bot")
    os.chmod(fake.token, 0o600)
    external_vault.config_file().chmod(0o620)
    with pytest.raises(external_vault.BackendError, match="chmod"):
        credential_vault.lease("gh/bot", "bot")
    external_vault.config_file().chmod(0o600)
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE
    ca = fake.cert.rename(fake.folder / "new.pem")  # the CA file moves together with the configuration
    configure(fake.url, ca, {"type": "token_file", "path": fake.token})
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE
    external_vault.config_file().unlink()
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")


@pytest.mark.parametrize("change", [{"address": "http://localhost:8200"}, {"address": "https://u:p@localhost"}, {"address": "https://localhost/v1"}, {"timeout": 0}, {"timeout": 60}, {"timeout": True},
                                    {"token": "x"}, {"auth": {"type": "token", "token": "x"}}, {"auth": {"type": "token_file"}}, {"auth": {"type": "approle", "role_id": "r", "secret_id": "x"}}, {"auth": "x"},
                                    {"namespace": "a\r\nX: 1"}])
def test_a_bad_configuration_is_refused(fake, change):
    link()
    f = external_vault.config_file()
    f.write_text(yaml.safe_dump(yaml.safe_load(f.read_text()) | change))
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")


@pytest.mark.parametrize("path", ["../sys/x", "a/../b", "a?version=1", "a#b", "/a", "a/", "a//b", ".", "a b", "a%2fb"])
def test_a_path_cannot_leave_the_mount(fake, path):
    for k in ({"path": path}, {"path": "a", "mount": path}):
        with pytest.raises(SecretError):
            credential_vault.link_external("gh/bot", field="token", allow=["bot"], **k)
    assert not fake.seen


# ---------- login ----------

def test_the_token_file_is_read_each_time(fake):
    link()
    secret_file(Path(fake.token), "revoked")
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")
    secret_file(Path(fake.token), "t2")
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE


def test_approle_logs_in_once_and_again_when_the_token_ends(fake, monkeypatch):
    configure(fake.url, fake.cert, fake.approle)
    link()
    out = []
    ts = [threading.Thread(target=lambda: out.append(credential_vault.lease("gh/bot", "bot")[1])) for _ in range(8)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert out == [VALUE] * 8 and fake.logins == 1
    fake.good = {"t2"}  # t1 was revoked
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")
    assert fake.logins == 1  # directly after a login a refusal does not cause logins without end
    monkeypatch.setattr(external_vault, "RELOGIN", 0)
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE and fake.logins == 2
    assert nowhere("t2")


def test_a_wrong_secret_id_is_refused(fake):
    secret_file(Path(fake.approle["secret_id_file"]), "wrong")
    configure(fake.url, fake.cert, fake.approle)
    with pytest.raises(external_vault.BackendError, match="AppRole"):
        link()


# ---------- the commands ----------

def test_commands(fake, person, monkeypatch):
    monkeypatch.setattr(reviewers, "login", reviewers.get)
    code, out = person("credential-management", "link-external", "gh/bot", "--path", "github/bot", "--field", "token", "--agent", "bot", "--owner", "ann", "--by", somebody())
    assert code == 0 and "版本 1" in out and VALUE not in out
    assert person("credential-management", "check-external")[0] == 0
    fake.answer = (404, {}, {})
    code, out = person("credential-management", "check-external")
    assert code == 2 and "没有这个条目" in out


# ---------- a real Vault ----------

def test_real_vault_token_file(vault):
    vault.write("github/bot", {"token": VALUE})
    vault.configure()
    assert link() == 1 and credential_vault.lease("gh/bot", "bot")[1] == VALUE
    assert vault.write("github/bot", {"token": "second-value-0002"}) == 2
    assert credential_vault.lease("gh/bot", "bot")[1] == "second-value-0002" and abs(credential_vault.listing()[0]["rotated"] - time.time()) < 60
    vault.call("DELETE", "secret/data/github/bot")
    with pytest.raises(external_vault.BackendError, match="没有这个条目"):
        credential_vault.lease("gh/bot", "bot")
    vault.write("github/bot", {"other": "x"})
    with pytest.raises(external_vault.BackendError, match="字段"):
        credential_vault.lease("gh/bot", "bot")
    vault.write("github/bot", {"token": VALUE})
    t = vault.token()
    vault.configure(t)
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE
    vault.call("POST", "auth/token/revoke", token=t)
    with pytest.raises(external_vault.BackendError, match="策略|令牌"):
        credential_vault.lease("gh/bot", "bot")
    vault.configure()
    vault.call("PUT", "sys/seal")
    with pytest.raises(external_vault.BackendError, match="封存"):
        credential_vault.lease("gh/bot", "bot")
    assert nowhere(VALUE) and nowhere(t)


def test_real_vault_approle(vault, monkeypatch):
    vault.write("github/bot", {"token": VALUE})
    sid = vault.approle(token_ttl="2s", token_max_ttl="2s")
    link()
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE
    time.sleep(2.5)  # the login has ended
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE
    vault.call("POST", "auth/approle/role/reader/secret-id/destroy", secret_id=sid)
    time.sleep(2.5)
    with pytest.raises(external_vault.BackendError, match="AppRole"):
        credential_vault.lease("gh/bot", "bot")
    assert nowhere(VALUE) and nowhere(sid)


def test_real_vault_policy_decides_too(vault):
    vault.call("POST", "sys/mounts/other", type="kv", options={"version": "2"})
    vault.call("POST", "sys/mounts/old", type="kv", options={"version": "1"})
    vault.call("POST", "other/data/x", data={"token": VALUE})
    vault.call("POST", "old/x", token=VALUE)
    vault.configure()
    with pytest.raises(external_vault.BackendError, match="策略"):
        credential_vault.link_external("a/b", "x", "token", ["bot"], mount="other")
    vault.configure("root")
    assert credential_vault.link_external("a/b", "x", "token", ["bot"], mount="other") == 1
    with pytest.raises(external_vault.BackendError):
        credential_vault.link_external("a/c", "x", "token", ["bot"], mount="old")


def test_a_file_of_another_user_is_only_accepted_on_a_read_only_mount(tmp_path, monkeypatch):
    f, me, real = tmp_path / "x", os.getuid(), os.statvfs
    f.write_text("x")
    f.chmod(0o600)
    external_vault.only_owner_writes(f, private=True)
    if me == 0:
        os.chown(f, 1000, 1000)
    else:
        monkeypatch.setattr(os, "getuid", lambda: me + 1)
    with pytest.raises(ValueError):
        external_vault.only_owner_writes(f)
    monkeypatch.setattr(os, "statvfs", lambda p: type("S", (), {"f_flag": real(p).f_flag | os.ST_RDONLY}))
    external_vault.only_owner_writes(f)
    with pytest.raises(ValueError):
        external_vault.only_owner_writes(f, private=True)


def test_a_ca_file_that_others_can_change_is_refused(fake):
    link()
    fake.cert.chmod(0o666)
    with pytest.raises(external_vault.BackendError, match="chmod"):
        credential_vault.lease("gh/bot", "bot")
