"""K11 external backend. Fast tests with a small HTTPS server; and, when TEST_VAULT_BINARY names a vault binary, with a real Vault in dev mode."""
import os
import threading
import time
from pathlib import Path

import pytest
import yaml

from credential_management import application_key_audit, credential_vault, external_vault, provider_revocation
from credential_management.credential_vault import SecretError
from human_approval import reviewers
from inspection_runtime.data_types import home
from inspection_runtime.state_store import Audit, db
from tool_testing.https_service import certificate
from tool_testing.people import seed, signed_out, somebody
from tool_testing.scenes.external_vault import TOKEN, VALUE, configure, events, fake, link, nowhere, secret_file, vault  # noqa: F401  (fake and vault are fixtures)


def seeded():
    seed("sec", "sec", "security", "1", "correct horse battery")
    return "sec"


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
    assert len(fake.seen) == n + 1  # disable() looks which value it stopped
    with pytest.raises(SecretError):
        credential_vault.lease("gh/bot", "bot")
    assert len(fake.seen) == n + 1  # refused before Vault is asked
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
    again(fake)
    with pytest.raises(SecretError, match="已停用"):  # a new version with the same value is no new key
        link()
    newer(fake)
    assert link() == 3 and credential_vault.lease("gh/bot", "bot")[1] == fake.data["token"]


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


def again(fake, value=None, after=None):
    """A new version in Vault. Without `value` the token is the same, as when somebody edits the field next to it. `after`: seconds from now to its time."""
    fake.older[fake.version] = fake.data, fake.made
    fake.version += 1
    after = 5 * fake.version if after is None else after
    fake.made, fake.data = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + after)), {"token": value or fake.data["token"], "user": f"u{fake.version}"}


def newer(fake, after=None):
    again(fake, f"value-of-version-{fake.version + 1}", after)


def before_fingerprints():
    """As an earlier version of this tool left the entry."""
    with db() as c:
        c.execute("UPDATE vault_meta SET fp='' WHERE name IN (SELECT name FROM vault_external)")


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
    credential_vault.put("k", VALUE, ["bot"], upstream="proj_a/key_Same")
    credential_vault.put("k", "local-value-2", ["bot"])
    credential_vault.confirm_revoked(credential_vault.retired()[0]["id"])
    in_use = lambda: [s["name"] for s in credential_vault.ended_in_use()]
    assert in_use() == ["gh/bot"]
    link()
    assert in_use() == ["gh/bot"]  # the same version, the same dead key
    again(fake)
    for more in ({}, {"upstream": "proj_a/key_Same"}):
        link(**more)
        assert credential_vault.lease("gh/bot", "bot")[1] == VALUE and in_use() == ["gh/bot"]  # another version, the same dead key
    with pytest.raises(SecretError, match="编号"):
        link(upstream="proj_a/key_New")
    newer(fake)
    link()
    assert not in_use() and "upstream" not in credential_vault.listing()[0]


def ended_elsewhere(number="proj_a/key_Same", value="local-value-1"):
    """The key ends under the name k."""
    credential_vault.put("k", value, ["bot"], upstream=number)
    credential_vault.put("k", "local-value-2", ["bot"])
    credential_vault.confirm_revoked(next(r["id"] for r in credential_vault.retired() if r["name"] == "k"))


@pytest.mark.parametrize("begun", [False, True])
@pytest.mark.parametrize("external", [False, True])
def test_the_mark_of_an_ended_key_goes_when_the_entry_gets_a_new_value_from_vault(fake, external, begun):
    if external:
        link(upstream="proj_a/key_Same")
    else:
        credential_vault.put("gh/bot", "local-value-1", ["bot"], upstream="proj_a/key_Same")
    ended_elsewhere(value=VALUE if external else "local-value-1")
    assert [s["name"] for s in credential_vault.ended_in_use()] == ["gh/bot"]
    if begun:
        credential_vault.disable("gh/bot", "leak")
        credential_vault.begin_revocation("gh/bot", "proj_a/key_Same")
    newer(fake)
    link(upstream="proj_a/key_New")
    assert not credential_vault.ended_in_use() and credential_vault.lease("gh/bot", "bot")[1] == fake.data["token"]
    assert [(r["name"], r["upstream"]) for r in credential_vault.retired()] == [("gh/bot", "proj_a/key_Same")]


@pytest.mark.parametrize("same", ["number", "value"])
def test_a_key_that_ended_is_not_linked_under_a_new_name(fake, same):
    ended_elsewhere(value=VALUE if same == "value" else "local-value-1")
    with pytest.raises(SecretError, match="吊销"):
        link(**({"upstream": "key_Same"} if same == "number" else {}))
    assert not credential_vault.externals()


# ---------- a version in Vault is not a value ----------

@pytest.mark.parametrize("old", ["", "before fingerprints", "disabled before fingerprints"])
@pytest.mark.parametrize("begun", [False, True])
def test_a_leaked_key_does_not_come_back_with_a_new_version(fake, begun, old):
    link(upstream="proj_a/key_Old")
    if old == "before fingerprints":
        before_fingerprints()
    credential_vault.disable("gh/bot", "leak")
    if old == "disabled before fingerprints":
        before_fingerprints()
        with db() as c:
            c.execute("UPDATE vault_meta SET meta=json_remove(meta, '$.unread')")
    known = credential_vault.unrevoked()[0]["upstream"]
    assert known == "proj_a/key_Old" + "（未核对）" * (old == "before fingerprints")
    number = credential_vault.begin_revocation("gh/bot", known) if begun else ""
    again(fake)
    for more in ({}, {"upstream": "proj_a/key_Old"}, {"upstream": "KEY 1"}):
        with pytest.raises(SecretError):
            link(**more)
    with pytest.raises(SecretError):
        link("gh/late")  # nor under another name
    if begun:
        credential_vault.confirm_revoked(number)
        with pytest.raises(SecretError):
            link()
    assert begun or [s["name"] for s in credential_vault.unrevoked()] == ["gh/bot"]
    with pytest.raises(SecretError):
        credential_vault.lease("gh/bot", "bot")
    newer(fake)
    link(upstream="proj_a/key_New")
    assert credential_vault.lease("gh/bot", "bot")[1] == fake.data["token"]
    assert [(r["state"], r["upstream"]) for r in credential_vault.retired()] == ([("leaked", "proj_a/key_Old" + "（未核对）" * bool(old))] if not begun else
                                                                            [("leaked", "")] if old.startswith("disabled") else [])  # nobody knows which value was revoked


def test_an_entry_in_use_from_before_fingerprints_keeps_its_number(fake):
    link(upstream="proj_a/key_Same")
    before_fingerprints()
    again(fake)
    ended_elsewhere()
    in_use = lambda: [s["name"] for s in credential_vault.ended_in_use()]
    credential_vault.lease("gh/bot", "bot")
    assert in_use() == ["gh/bot"]
    before_fingerprints()
    again(fake)
    link()
    assert in_use() == ["gh/bot"]


@pytest.mark.parametrize("dead", ["disabled", "leaked", "ended", "retired here"])
def test_a_key_that_is_dead_does_not_come_in_through_vault(fake, person, dead):
    """`vault kv rollback`, or somebody who writes the old key again."""
    link()
    bad = "a-dead-value-0001"
    if dead == "retired here":
        again(fake, bad)
        credential_vault.lease("gh/bot", "bot")
        newer(fake)
    else:
        credential_vault.put("k", bad, ["bot"])
        credential_vault.disable("k", "leak")
        if dead != "disabled":
            credential_vault.put("k", "local-value-2", ["bot"])
        if dead == "ended":
            credential_vault.confirm_revoked(credential_vault.retired()[0]["id"])
    good = fake.data["token"]
    assert credential_vault.lease("gh/bot", "bot")[1] == good
    again(fake, bad + "\n")
    with pytest.raises(external_vault.BackendError, match="退役") as e:
        credential_vault.lease("gh/bot", "bot")
    assert bad not in str(e.value) and events("secret_backend_failed") and nowhere(bad)
    for name in ("gh/bot", "gh/late"):
        with pytest.raises(SecretError):
            link(name)
    code, out = person("credential-management", "check-external")
    assert code == 2 and "退役" in out and "正常" not in out
    again(fake, good)
    assert credential_vault.lease("gh/bot", "bot")[1] == good and person("credential-management", "check-external")[0] == 0


@pytest.mark.parametrize("by", ["lease", "link"])
def test_a_value_that_was_rotated_in_vault_is_open_work(fake, by):
    link(upstream="proj_a/key_Old")
    newer(fake)
    credential_vault.lease("gh/bot", "bot") if by == "lease" else link(upstream="proj_a/key_New")
    old, = credential_vault.retired()
    assert (old["name"], old["state"], old["upstream"]) == ("gh/bot", "grace", "proj_a/key_Old")
    credential_vault.confirm_revoked(old["id"])  # the usual order: a new value first, then the old key ends
    assert not credential_vault.ended_in_use() and credential_vault.listing()[0].get("upstream") == (None if by == "lease" else "proj_a/key_New")
    with pytest.raises(SecretError):
        credential_vault.rollback("gh/bot")


@pytest.mark.parametrize("by", ["lease", "link"])
def test_a_new_version_with_the_same_value_is_no_rotation(fake, by):
    link(upstream="proj_a/key_Old")
    before = credential_vault.listing()[0]["rotated"]
    again(fake)
    credential_vault.lease("gh/bot", "bot") if by == "lease" else link()
    entry = credential_vault.listing()[0]
    assert (entry["rotated"], entry["upstream"]) == (before, "proj_a/key_Old") and credential_vault.externals()[0]["version"] == 2
    assert not credential_vault.retired() and not events("secret_rotated")


def test_an_answer_that_was_overtaken_changes_nothing(fake, monkeypatch):
    link()
    real, stale = external_vault.Client.read, [("a-version-between", 2, 0.0)]
    again(fake), newer(fake)
    credential_vault.lease("gh/bot", "bot")
    monkeypatch.setattr(external_vault.Client, "read", lambda self, *a: stale.pop() if stale else real(self, *a))
    assert credential_vault.lease("gh/bot", "bot")[1] == fake.data["token"]
    assert len(credential_vault.retired()) == 1


def test_check_external_names_a_dead_key_that_is_in_use(fake, person):
    link(upstream="proj_a/key_Same")
    ended_elsewhere(value=VALUE)
    code, out = person("credential-management", "check-external")
    assert code == 2 and "吊销" in out and "正常" not in out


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


@pytest.mark.parametrize("data, meta", [({"token": "abc\ud800def-secret"}, {}), ({"token": " \n"}, {}), ({"token": VALUE}, {"version": True}), ({"token": VALUE}, {"version": 2**80}),
                                        ({"token": VALUE}, {"created_time": "0001-01-01T00:00:00"})])
def test_an_answer_that_cannot_be_stored_is_a_wrong_answer(fake, person, data, meta):
    link()
    link("gh/second")
    fake.answer = (200, {"data": {"data": data, "metadata": META | meta}}, {})
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")
    with db() as c:
        assert c.execute("SELECT state FROM leases").fetchone()[0] == "failed" and events("secret_backend_failed")
    code, out = person("credential-management", "check-external")
    assert code == 2 and "gh/second" in out and "2 个问题" in out  # the next entries are still looked at


def test_a_login_token_that_is_no_token_is_refused(fake, monkeypatch):
    configure(fake.url, fake.cert, fake.approle)
    for token, lease in (("abc\ud800", 1), ("two words", 1), ("", 1), (None, 1), ("a-good-token", 10**400), ("a-good-token", -1)):
        monkeypatch.setattr(external_vault.Client, "_ask", lambda *a, **k: (200, {"auth": {"client_token": token, "lease_duration": lease}}))
        with pytest.raises(external_vault.BackendError, match="AppRole"):
            link()


# ---------- the number belongs to one value ----------

def test_the_same_link_command_after_a_rotation_does_not_take_the_old_number(fake):
    link(upstream="proj_a/key_Old")
    newer(fake)
    with pytest.raises(SecretError, match="自己的编号"):
        link(upstream="proj_a/key_Old")
    link(upstream="proj_a/key_New")
    assert [r["upstream"] for r in credential_vault.retired()] == ["proj_a/key_Old"]


@pytest.mark.parametrize("by", ["nothing", "lease", "link", "the same command twice"])
def test_a_number_from_before_fingerprints_is_not_revoked_without_a_person(fake, monkeypatch, by):
    """Vault may have had another value in the meantime: the number can be the one of an older key."""
    link(upstream="proj_a/key_Old")
    before_fingerprints()
    newer(fake)
    if by == "lease":
        credential_vault.lease("gh/bot", "bot")
    for _ in range({"link": 1, "the same command twice": 2}.get(by, 0)):
        link(upstream="proj_a/key_Old")
    credential_vault.disable("gh/bot", "leak")
    monkeypatch.setattr(provider_revocation, "_http", lambda *a: 1 / 0)
    with pytest.raises(SecretError, match="没有保存值的指纹"):
        provider_revocation.revoke("gh/bot")
    assert credential_vault.unrevoked()
    newer(fake)
    link(upstream="proj_a/key_New")
    old, = (r for r in credential_vault.retired() if r["upstream"])
    with pytest.raises(SecretError, match="没有保存值的指纹"):  # the doubt went with the number
        provider_revocation.revoke(old["id"])
    credential_vault.disable("gh/bot", "leak")
    assert not credential_vault.revocation("gh/bot")["doubt"]  # the new number is known


# ---------- a value that Vault had and nobody asked for ----------

listed = lambda: sorted((r["name"], r["state"], r["upstream"]) for r in credential_vault.retired())
DOWN = (503, {}, {})


def refused(fake, value):
    """This value does not come into use: not by a rollback in Vault, not by a lease, a link or another name."""
    again(fake, value)
    for step in (lambda: credential_vault.lease("gh/bot", "bot"), link, lambda: link("gh/late"), lambda: credential_vault.put("late", value, ["bot"])):
        with pytest.raises(SecretError):
            step()


@pytest.mark.parametrize("looked", [False, True], ids=["", "check-external"])
def test_a_value_that_was_rotated_in_vault_and_never_leased_is_the_one_that_leaked(fake, person, looked):
    link(upstream="proj_a/key_Old")
    newer(fake, -60)
    leaked = fake.data["token"]
    if looked:
        assert person("credential-management", "check-external")[0] == 0
        assert listed() == [("gh/bot", "grace", "proj_a/key_Old")]  # the tool read another value, so the first one is replaced
    credential_vault.disable("gh/bot", "leak")
    assert listed() == [("gh/bot", "leaked", "proj_a/key_Old")]
    entry, = credential_vault.unrevoked()
    assert entry["name"] == "gh/bot" and not entry.get("upstream")  # the number is the one of the first value
    with pytest.raises(SecretError, match="编号"):
        provider_revocation.revoke("gh/bot")
    with pytest.raises(SecretError, match="已停用"):
        link()
    newer(fake)
    link()
    assert [x[1:] for x in listed()] == [("leaked", ""), ("leaked", "proj_a/key_Old")]
    refused(fake, leaked)
    for r in credential_vault.retired():
        if not r["upstream"]:
            credential_vault.confirm_revoked(r["id"])
    refused(fake, leaked)


def test_a_version_between_that_nobody_read_is_open_work_too(fake):
    link(upstream="proj_a/key_Old")
    newer(fake, -60)
    between = fake.data["token"]
    newer(fake, -50)
    credential_vault.lease("gh/bot", "bot")
    credential_vault.disable("gh/bot", "leak")
    assert listed() == [("gh/bot", "leaked", ""), ("gh/bot", "leaked", "proj_a/key_Old")]
    newer(fake)
    link()
    refused(fake, between)


def test_a_version_that_vault_no_longer_has_waits_for_a_person(fake, person):
    link(upstream="proj_a/key_Old")
    newer(fake, -60), newer(fake, -50)
    del fake.older[2]
    credential_vault.disable("gh/bot", "leak")
    unread, = (r for r in credential_vault.retired() if r["state"] == "unread")
    assert "Vault 版本 2" in person("credential-management", "pending-revocations")[1]
    newer(fake)
    for name in ("gh/bot", "gh/late"):  # it may be the value of version 2 again
        with pytest.raises(SecretError, match="confirm-revocation"):
            link(name)
    credential_vault.disable("gh/bot", "again")
    assert [r["id"] for r in credential_vault.retired() if r["state"] == "unread"] == [unread["id"]]
    credential_vault.confirm_revoked(unread["id"])
    newer(fake)
    link()


@pytest.mark.parametrize("new", [1, 2, 5])
def test_an_entry_of_vault_that_was_deleted_and_made_again(fake, new):
    """Its versions start again, and nobody can read any more what it held when the entry was disabled."""
    link()
    newer(fake, -60)
    credential_vault.lease("gh/bot", "bot")
    newer(fake, -50)
    fake.answer = (404, {}, {})
    credential_vault.disable("gh/bot", "leak")
    fake.answer = None
    fake.older, fake.version = {}, new - 1
    again(fake, "value-of-the-new-entry")
    fake.older = {n: (fake.data, fake.made) for n in range(1, new)}
    with pytest.raises(SecretError, match="confirm-revocation"):
        link()


def test_an_enabled_entry_after_a_false_alarm_has_the_value_of_vault(fake):
    link(upstream="proj_a/key_Old")
    newer(fake, -60)
    credential_vault.disable("gh/bot", "false alarm")
    assert credential_vault.enable("gh/bot", seeded()) == []
    assert credential_vault.lease("gh/bot", "bot")[1] == fake.data["token"]


@pytest.mark.parametrize("by", ["link", "check-external"])
def test_vault_does_not_answer_when_the_entry_is_disabled(fake, person, by):
    """Nothing keeps the entry in use. What Vault held at that time is read later, before anything comes back."""
    link(upstream="proj_a/key_Old")
    link("gh/two", ["two"])
    newer(fake, -60)
    leaked, fake.answer = fake.data["token"], DOWN
    code, out = person("credential-management", "disable", "gh/bot", "--reason", "leak")
    assert code == 0 and "没有读完" in out and credential_vault.listing()[0]["state"] == "disabled"
    fake.answer = None
    with pytest.raises(SecretError):  # nobody knows yet that this is the value of the disabled entry
        credential_vault.lease("gh/two", "two")
    if by == "link":
        with pytest.raises(SecretError, match="已停用"):
            link()
    else:
        assert "已停用" in person("credential-management", "check-external")[1]
    assert listed() == [("gh/bot", "leaked", "proj_a/key_Old")] and credential_vault.unrevoked()
    newer(fake)
    good = fake.data["token"]
    link()
    assert credential_vault.lease("gh/bot", "bot")[1] == good
    refused(fake, leaked)


def test_vault_answers_again_only_after_the_new_value_was_written(fake):
    link(upstream="proj_a/key_Old")
    newer(fake, -60)
    leaked, fake.answer = fake.data["token"], DOWN
    credential_vault.disable("gh/bot", "leak")
    fake.answer = None
    newer(fake)
    link()
    assert credential_vault.lease("gh/bot", "bot")[1] == fake.data["token"]
    assert listed() == [("gh/bot", "leaked", ""), ("gh/bot", "leaked", "proj_a/key_Old")]
    refused(fake, leaked)


@pytest.mark.parametrize("twice", [False, True])
def test_an_old_version_that_vault_dropped_before_it_answered_again_waits_for_a_person(fake, twice):
    newer(fake, -90)
    link()
    fake.answer = DOWN
    credential_vault.disable("gh/bot", "leak")
    fake.answer = None
    del fake.older[1]
    if twice:
        credential_vault.disable("gh/bot", "another case")
    newer(fake)
    with pytest.raises(SecretError, match="confirm-revocation"):
        link()
    assert ("gh/bot", "unread", "Vault 版本 1 没有读到") in listed()


def test_the_old_versions_cannot_be_read(fake, monkeypatch):
    link()
    newer(fake, -60)
    real = external_vault.Client.read

    def read(self, mount, path, field, version=0):
        if version:
            raise external_vault.BackendError("Vault 返回 500")
        return real(self, mount, path, field)
    monkeypatch.setattr(external_vault.Client, "read", read)
    credential_vault.disable("gh/bot", "leak")
    newer(fake)
    with pytest.raises(SecretError, match="没有读完"):
        link()
    monkeypatch.undo()


def test_an_entry_that_is_disabled_inside_a_transaction_is_looked_at_later(fake):
    link()
    n = len(fake.seen)
    with db():
        credential_vault.disable("gh/bot", "leak")
    assert len(fake.seen) == n and credential_vault.listing()[0]["unread"]


def test_a_value_from_before_the_entry_was_disabled_is_not_new(fake):
    """For example from a snapshot that somebody restored: Vault did not have it when the entry was disabled."""
    link()
    credential_vault.disable("gh/bot", "leak")
    newer(fake, -60)
    with pytest.raises(SecretError, match="已停用"):
        link()


def test_two_entries_of_one_place(fake):
    link(), link("gh/two", ["two"])
    newer(fake, -60)
    credential_vault.disable("gh/bot", "leak")
    assert [s["name"] for s in credential_vault.ended_in_use()] == ["gh/two"]
    with pytest.raises(SecretError):
        credential_vault.lease("gh/two", "two")


def test_a_value_that_was_replaced_and_is_in_vault_again_leaked_too(fake):
    link(), link("gh/two", ["two"])
    newer(fake, -60)
    credential_vault.lease("gh/bot", "bot")
    again(fake, VALUE, -50)
    assert not credential_vault.ended_in_use()
    credential_vault.disable("gh/bot", "leak")
    assert [s["name"] for s in credential_vault.ended_in_use()] == ["gh/two"]


# ---------- versions without a key, and versions that were not read ----------

def raw(fake, data, after=-60):
    again(fake, "x", after)
    fake.data = data


def confirm_unread():
    for r in credential_vault.retired():
        if r["state"] == "unread":
            credential_vault.confirm_revoked(r["id"])


@pytest.mark.parametrize("blank", ["", " \n", None])
@pytest.mark.parametrize("down", [False, True])
def test_a_version_without_a_key_does_not_stop_the_look(fake, blank, down):
    """Somebody blanks the key in Vault first and disables the entry then."""
    link(upstream="proj_a/key_Old")
    newer(fake, -90)
    leaked = fake.data["token"]
    raw(fake, {"token": blank})
    fake.answer = DOWN if down else None
    credential_vault.disable("gh/bot", "leak")
    fake.answer = None
    newer(fake)
    link()
    assert credential_vault.lease("gh/bot", "bot")[1] == fake.data["token"]
    assert listed() == [("gh/bot", "leaked", ""), ("gh/bot", "leaked", "proj_a/key_Old")]
    refused(fake, leaked), refused(fake, VALUE)


@pytest.mark.parametrize("first", ["", None, 123])
def test_a_placeholder_as_the_first_version(fake, first):
    fake.data = {"token": first}
    newer(fake, -90), newer(fake, -80)
    link()
    credential_vault.disable("gh/bot", "leak")
    newer(fake)
    link()
    refused(fake, "value-of-version-2")


@pytest.mark.parametrize("data", [{"token": 12345678}, {"token": "\ud800"}, {"token": {"a": VALUE}}, {"other": VALUE}, "deleted"], ids=["number", "half", "object", "no-field", "deleted"])
@pytest.mark.parametrize("newest", [True, False])
def test_a_version_that_may_have_had_a_key_waits_for_a_person(fake, person, data, newest):
    link(upstream="proj_a/key_Old")
    newer(fake, -90)
    raw(fake, {"token": "never-shown"} if data == "deleted" else data)
    if not newest:
        newer(fake, -50)
    if data == "deleted":
        if newest:
            fake.data = None  # as after `vault kv delete`
        else:
            fake.older[3] = None, fake.older[3][1]
    out = person("credential-management", "disable", "gh/bot", "--reason", "leak")[1]
    assert "没有读完" not in out and "由人确认" in out and "每个版本" not in out
    assert ("gh/bot", "unread", "Vault 版本 3 没有读到") in listed() and ("gh/bot", "leaked", "proj_a/key_Old") in listed()
    fake.data = fake.data or {"token": "x"}
    newer(fake)
    with pytest.raises(SecretError, match="confirm-revocation"):
        link()
    confirm_unread()
    link()
    refused(fake, "value-of-version-2")


def test_the_deleted_current_version_is_not_replaced_by_an_older_one(fake):
    """After a false alarm somebody undeletes it: the entry works again with the value that it had."""
    newer(fake, -90)
    link()
    data, fake.data = fake.data, None
    credential_vault.disable("gh/bot", "false alarm")
    fake.data = data
    assert credential_vault.enable("gh/bot", seeded()) == []
    assert credential_vault.lease("gh/bot", "bot")[1] == fake.data["token"]


def test_a_path_that_is_gone_from_vault_does_not_stop_a_new_path(fake, person):
    link()
    fake.answer = (404, {"errors": []}, {})
    assert "没有读完" in person("credential-management", "disable", "gh/bot", "--reason", "leak")[1]
    assert "已停用" in person("credential-management", "check-external")[1]
    fake.answer = None
    newer(fake)
    new = lambda: credential_vault.link_external("gh/bot", "github/new", "token", ["bot"])
    with pytest.raises(SecretError, match="confirm-revocation"):
        new()
    confirm_unread()
    new()


@pytest.mark.parametrize("dropped", [False, True])
def test_versions_that_were_not_read_are_named(fake, person, dropped):
    """More versions than are read, or Vault has dropped them. The tool says so and does not claim to know every value."""
    for _ in range(29):
        newer(fake, -900)
    link()
    if dropped:
        for n in range(1, 21):
            del fake.older[n]
    out = person("credential-management", "disable", "gh/bot", "--reason", "leak")[1]
    says = f"版本 1–{20 if dropped else 9} 没有读到"
    assert says in out and "每个版本" not in out
    assert says in person("credential-management", "check-external")[1]
    assert {r["state"] for r in credential_vault.retired()} == {"leaked"}
    newer(fake)
    link()
    assert not {"unread", "missed"} & credential_vault.listing()[0].keys()


def test_disable_says_that_every_version_was_read(fake, person):
    link()
    newer(fake, -60)
    out = person("credential-management", "disable", "gh/bot", "--reason", "leak")[1]
    assert "每个版本的值都当作已泄露" in out and "没有读" not in out


def test_the_value_in_use_is_known_also_when_vault_dropped_its_version(fake, person):
    link()
    newer(fake, -60)
    del fake.older[1]
    assert "每个版本的值都当作已泄露" in person("credential-management", "disable", "gh/bot", "--reason", "leak")[1]


@pytest.mark.parametrize("done", ["begin", "confirm"])
def test_an_entry_that_was_not_read_stays_named_after_its_revocation(fake, person, done):
    link(upstream="proj_a/key_Old", tenant="c1")
    newer(fake, -60)
    fake.answer = DOWN
    credential_vault.disable("gh/bot", "leak")
    if done == "begin":
        credential_vault.begin_revocation("gh/bot", "proj_a/key_Old")
    else:
        assert person("credential-management", "confirm-revocation", "gh/bot")[0] == 0
    out = person("credential-management", "pending-revocations")[1]
    assert "gh/bot  已停用，没有读完 Vault" in out and "check-external" in out
    fake.answer = None
    person("credential-management", "check-external")
    out = person("credential-management", "pending-revocations")[1]
    assert "没有读完" not in out and "gh/bot  已停用，没有换成新值" in out  # now the value that nobody had read is on the list


def test_purge_names_an_entry_that_was_not_read(fake, person):
    seeded()
    link(tenant="c1")
    fake.answer = DOWN
    credential_vault.disable("gh/bot", "leak")
    credential_vault.confirm_revoked("gh/bot")
    assert "没有读完 gh/bot" in person("credential-management", "purge-tenant", "c1")[1]


def test_a_server_that_ignores_the_version_is_no_look_at_the_old_ones(fake, person):
    link()
    newer(fake, -60), newer(fake, -50)
    fake.answer = (200, {"data": {"data": fake.data, "metadata": {"version": 3, "created_time": fake.made, "deletion_time": "", "destroyed": False}}}, {})
    credential_vault.disable("gh/bot", "leak")
    assert "没有读完" in person("credential-management", "pending-revocations")[1]
    with pytest.raises(SecretError, match="不是所要的版本"):
        link()


def test_a_slow_vault_does_not_hold_up_a_stop_and_is_read_to_the_end_later(fake, person, monkeypatch):
    link()
    for _ in range(12):
        newer(fake, -60)
    monkeypatch.setattr(credential_vault, "LOOK_SECONDS", 0.5)
    fake.delay, start = 0.2, time.monotonic()
    out = person("credential-management", "disable", "gh/bot", "--reason", "leak")[1]
    assert time.monotonic() - start < 2 and "没有读完" in out
    assert "没有读完" not in person("credential-management", "check-external")[1]  # else a vault that is always this slow is never read
    assert len(credential_vault.retired()) == 12


def while_reading(monkeypatch, step):
    """Something happens once while Vault answers."""
    real, todo = external_vault.Client.read, [step]

    def read(self, *a):
        out = real(self, *a)
        if todo:
            todo.pop()()
        return out
    monkeypatch.setattr(external_vault.Client, "read", read)


def test_an_entry_that_is_disabled_while_it_is_linked_stays_disabled(fake, monkeypatch):
    link()
    newer(fake)

    def stop():
        with db():  # without a look at Vault
            credential_vault.disable("gh/bot", "leak")
    while_reading(monkeypatch, stop)
    with pytest.raises(SecretError, match="已停用"):
        credential_vault.link_external("gh/bot", "github/new", "token", ["bot"])
    assert credential_vault.listing()[0]["state"] == "disabled"


def test_a_look_at_a_place_that_changed_meanwhile_does_not_count(fake, monkeypatch):
    link()

    def move():
        with db() as c:
            c.execute("UPDATE vault_external SET path='github/new'")
    while_reading(monkeypatch, move)
    credential_vault.disable("gh/bot", "leak")
    assert credential_vault.listing()[0]["unread"] is True


def test_a_lease_from_before_the_place_changed_gives_nothing(fake):
    link()
    _, value = credential_vault.grant("gh/bot", "bot")
    credential_vault.link_external("gh/bot", "github/new", "token", ["bot"])
    with pytest.raises(SecretError, match="登记刚刚改变"):
        value()


@pytest.mark.parametrize("ended", [False, True])
@pytest.mark.parametrize("replaced", [False, True])
def test_the_provider_alone_never_closes_an_item_of_the_external_vault(fake, person, monkeypatch, replaced, ended):
    """The value can change there without this tool, so the number that ended may be the one of another value."""
    link(upstream="proj_a/key_Old")
    credential_vault.disable("gh/bot", "leak")
    item = "gh/bot"
    if replaced:
        newer(fake)
        link()
        item = credential_vault.retired()[0]["id"]
    state = lambda done: provider_revocation.State("n", "p", "k", "u", "s", done, "h")
    answers, ends = [state(ended), state(True)], []
    monkeypatch.setenv("OPENAI_ADMIN_KEY", "admin-credential-for-the-test")
    monkeypatch.setattr(provider_revocation, "_read", lambda *a: answers.pop(0))
    monkeypatch.setattr(provider_revocation, "_end", lambda *a: ends.append(a[1:]))
    code, out = person("credential-management", "revoke-at-provider", item, types=[item])
    assert code == 2 and "已吊销，提供方确认" not in out and "confirm-revocation" in out and len(ends) == (not ended)
    old, = credential_vault.retired()
    assert not events("secret_revoked_upstream")
    with pytest.raises(SecretError, match="外部 Vault"):
        credential_vault.confirm_revoked(old["id"], "provider")
    code, out = person("credential-management", "confirm-revocation", old["id"])
    assert code == 0 and "Vault" in out and not credential_vault.retired()


# ---------- login ----------

def test_the_token_file_is_read_each_time(fake):
    link()
    secret_file(Path(fake.token), "revoked")
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")
    secret_file(Path(fake.token), f"{TOKEN}2")
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE


def test_approle_logs_in_once_and_again_when_the_token_ends(fake, monkeypatch):
    configure(fake.url, fake.cert, fake.approle)
    link()
    out = []
    ts = [threading.Thread(target=lambda: out.append(credential_vault.lease("gh/bot", "bot")[1])) for _ in range(8)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert out == [VALUE] * 8 and fake.logins == 1
    fake.good = {f"{TOKEN}2"}  # the first one was revoked
    with pytest.raises(external_vault.BackendError):
        credential_vault.lease("gh/bot", "bot")
    assert fake.logins == 1  # directly after a login a refusal does not cause logins without end
    monkeypatch.setattr(external_vault, "RELOGIN", 0)
    assert credential_vault.lease("gh/bot", "bot")[1] == VALUE and fake.logins == 2
    assert nowhere(TOKEN)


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
