"""K11 external backend. Fast tests with a small HTTPS server; and, when TEST_VAULT_BINARY names a vault binary, with a real Vault in dev mode."""
import os
import threading
import time
from pathlib import Path

import pytest
import yaml

from credential_management import application_key_audit, credential_vault, external_vault
from credential_management.credential_vault import SecretError
from human_approval import reviewers
from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit, db
from tool_testing.https_service import certificate
from tool_testing.people import signed_out, somebody
from tool_testing.scenes.external_vault import VALUE, configure, events, fake, link, nowhere, secret_file, vault  # noqa: F401  (fake and vault are fixtures)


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


def newer(fake):
    fake.version, fake.made = fake.version + 1, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 5))


@pytest.mark.parametrize("more", [{}, {"upstream": "proj_a/key_New"}])
def test_a_leaked_value_stays_on_the_list_after_the_entry_has_a_new_one(fake, more):
    link(upstream="proj_a/key_Old")
    credential_vault.disable("gh/bot", "leak")
    assert [s["name"] for s in credential_vault.unrevoked()] == ["gh/bot"]
    newer(fake)
    link(**more)
    assert [(r["name"], r["state"], r["upstream"]) for r in credential_vault.retired()] == [("gh/bot", "leaked", "proj_a/key_Old")]
    assert credential_vault.listing()[0].get("upstream") == more.get("upstream")  # the old number is not the one of the new value


def test_a_link_after_a_revocation_that_began_adds_no_second_item(fake):
    link(upstream="proj_a/key_Old")
    credential_vault.disable("gh/bot", "leak")
    old = credential_vault.begin_revocation("gh/bot", "proj_a/key_Old")
    newer(fake)
    link()
    assert [r["id"] for r in credential_vault.retired()] == [old]


def test_a_local_entry_that_moves_after_its_revocation_began_adds_no_second_item(fake):
    credential_vault.put("gh/bot", "local-value-1", ["bot"], upstream="proj_a/key_Old")
    credential_vault.disable("gh/bot", "leak")
    old = credential_vault.begin_revocation("gh/bot", "proj_a/key_Old")
    link()
    assert [r["id"] for r in credential_vault.retired()] == [old]


def test_an_external_entry_with_a_key_that_ended_under_another_name(fake):
    link(upstream="proj_a/key_Same")
    credential_vault.put("k", "local-value-1", ["bot"], upstream="proj_a/key_Same")
    credential_vault.put("k", "local-value-2", ["bot"])
    credential_vault.confirm_revoked(credential_vault.retired()[0]["id"])
    in_use = lambda: [s["name"] for s in credential_vault.ended_in_use()]
    assert in_use() == ["gh/bot"]
    link()
    assert in_use() == ["gh/bot"]  # the same version, the same dead key
    newer(fake)
    link()
    assert not in_use() and "upstream" not in credential_vault.listing()[0]


def ended_elsewhere(number="proj_a/key_Same", value="local-value-1"):
    """The key ends under the name k. Whatever else has it is marked."""
    credential_vault.put("k", value, ["bot"], upstream=number)
    credential_vault.put("k", "local-value-2", ["bot"])
    credential_vault.confirm_revoked(next(r["id"] for r in credential_vault.retired() if r["name"] == "k"))


@pytest.mark.parametrize("begun", [False, True])
@pytest.mark.parametrize("external", [False, True])
def test_the_mark_of_an_ended_key_goes_when_the_entry_gets_a_new_value_from_vault(fake, external, begun):
    if external:
        link(upstream="proj_a/key_Same")
        credential_vault.disable("gh/bot", "leak")
        newer(fake)
        ended_elsewhere()
        with db() as c:  # that key ended after the new version was written
            c.execute("UPDATE vault_meta SET meta=json_set(meta, '$.ended', ?) WHERE name='gh/bot'", (time.time() + 60,))
    else:
        credential_vault.put("gh/bot", "local-value-1", ["bot"], upstream="proj_a/key_Same")
        ended_elsewhere()
        if begun:
            credential_vault.disable("gh/bot", "leak")
    assert "ended" in next(s for s in credential_vault.listing() if s["name"] == "gh/bot")
    if begun:
        credential_vault.begin_revocation("gh/bot", "proj_a/key_Same")
    link(upstream="proj_a/key_New")
    assert not credential_vault.ended_in_use() and credential_vault.lease("gh/bot", "bot")[1] == VALUE
    assert [(r["name"], r["upstream"]) for r in credential_vault.retired()] == [("gh/bot", "proj_a/key_Same")]


@pytest.mark.parametrize("same", ["number", "value"])
def test_a_key_that_ended_is_not_linked_under_a_new_name(fake, same):
    ended_elsewhere(value=VALUE if same == "value" else "local-value-1")
    with pytest.raises(SecretError, match="吊销"):
        link(**({"upstream": "key_Same"} if same == "number" else {}))
    assert not credential_vault.externals()


def test_a_vault_that_answers_byte_by_byte_is_refused_in_time(fake, monkeypatch):
    link()

    def drip(self):
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        for _ in range(80):
            time.sleep(0.1)
            self.wfile.write(b" ")
    monkeypatch.setattr(fake.RequestHandlerClass, "do_GET", drip)
    start = time.monotonic()
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")
    assert time.monotonic() - start < 4


def test_a_slow_vault_is_refused_in_time(fake):
    link()
    fake.delay, start = 5, time.time()
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")
    assert time.time() - start < 3


def test_tls_is_checked_and_the_environment_changes_nothing(fake, monkeypatch, tmp_path):
    link()
    (tmp_path / "o").mkdir()
    other, _ = certificate(tmp_path / "o")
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


def test_a_file_that_is_not_yaml_is_named_with_its_line(tmp_path):
    f = tmp_path / "external-vault.yaml"
    f.write_text("address: https://localhost\nauth: [\n")
    f.chmod(0o600)
    with pytest.raises(ValueError, match=r"external-vault\.yaml:3:1：不是合法的 YAML"):
        external_vault.Config.load(f)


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
