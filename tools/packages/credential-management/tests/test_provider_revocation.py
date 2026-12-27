"""K11: a key ends at OpenAI and Anthropic, and the places where a key is used. The provider here is a small HTTPS server on this machine; nothing was tried against the real ones."""
import json
import ssl
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from credential_management import application_key_audit, credential_vault, provider_revocation
from credential_management.credential_vault import SecretError
from human_approval import reviewers
from inspection_runtime.state_store import Audit, db
from tool_testing.https_service import certificate
from tool_testing.people import seed, signed_out
from tool_testing.scenes.external_vault import nowhere

ADMIN = "admin-credential-for-the-test-0001"
OPENAI, ANTHROPIC = "proj_abc123/key_AbCdEfGhIjKl", "apikey_01Rj2N8SVvo6BePZj99NhmiT"
KEY = {"openai": {"object": "organization.project.api_key", "id": "key_AbCdEfGhIjKl", "name": "Prod key", "status": "active", "deleted_at": None, "last_used_at": 1711471534,
                  "redacted_value": "sk-abc...def", "owner": {"type": "service_account"}},
       "anthropic": {"type": "api_key", "id": ANTHROPIC, "name": "Prod key", "status": "active", "partial_key_hint": "sk-ant-api03-R2D...igAA", "key_type": "user",
                     "scope": {"type": "workspace", "workspace_id": "wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ"}}}
READ = {"openai": "/v1/organization/projects/proj_abc123/api_keys/key_AbCdEfGhIjKl?include_disabled=true", "anthropic": f"/v1/organizations/api_keys/{ANTHROPIC}"}
UPSTREAM = {"openai": OPENAI, "anthropic": ANTHROPIC}
BOTH = pytest.mark.parametrize("who", ["openai", "anthropic"])
events = lambda name: [e for e in Audit().read() if e["event"] == name]


class Fake(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _any(self):
        s = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        s.seen.append((self.command, self.path, dict((k.lower(), v) for k, v in self.headers.items()), body))
        reading = self.command == "GET"
        if reading:
            status, out, head = s.reads.pop(0) if s.reads else (200, s.key, {})
        else:
            if s.works:
                s.key = s.key | ({"status": "inactive", "deleted_at": 1711557933} if self.command == "DELETE" else {"status": json.loads(body)["status"]})
            time.sleep(s.delay)
            status, out, head = s.answer or (200, {"object": "organization.project.api_key.deleted", "id": s.key["id"], "deleted": True} if self.command == "DELETE" else s.key, {})
        raw = out if isinstance(out, bytes) else json.dumps(out).encode()
        if s.drip.get(self.command):  # one byte at a time, each well within the time limit of a read
            start = b"HTTP/1.1 200 OK\r\nX-Slow: " if s.drip[self.command] == "headers" else b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"
            self.wfile.write(start)
            for _ in range(80):
                time.sleep(0.1)
                self.wfile.write(b" ")
            return
        self.send_response(status)
        for k, v in ({"Content-Length": str(len(raw))} | head).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)
    do_GET = do_POST = do_DELETE = _any


@pytest.fixture
def server(tmp_path, monkeypatch):
    """`start(who)` puts the fake in the place of this provider. Only a test can do that: the address is no argument, setting or variable."""
    running, (cert, key) = [], certificate(tmp_path)  # one certificate for all: a second server must be able to receive what a redirect would send there

    def start(who):
        s = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        s.daemon_threads, s.handle_error = True, lambda *a: None
        s.seen, s.reads, s.answer, s.works, s.delay, s.drip, s.key = [], [], None, True, 0, {}, KEY[who]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        s.socket = ctx.wrap_socket(s.socket, server_side=True)
        s.url = f"https://localhost:{s.server_port}"
        threading.Thread(target=s.serve_forever, args=(0.05,), daemon=True).start()
        running.append(s)
        monkeypatch.setitem(provider_revocation.HOSTS, who, s.url)
        monkeypatch.setenv(provider_revocation.ADMIN_KEY[who], ADMIN)
        monkeypatch.setattr(provider_revocation, "TIMEOUT", 0.5)
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        return s
    yield start
    for s in running:
        s.shutdown()
        s.server_close()


def leaked(who="openai", name="llm/prod"):
    """A key that leaked and was replaced. Returns the number of the open revocation."""
    credential_vault.put(name, "value-1", ["bot"], upstream=UPSTREAM[who])
    credential_vault.disable(name, "leak")
    credential_vault.put(name, "value-2", ["bot"], upstream="another")
    return next(r["id"] for r in credential_vault.retired() if r["name"] == name)


revoke = lambda person, item, types=None, **k: person("credential-management", "revoke-at-provider", item, types=[item] if types is None else types, **k)
calls = lambda s: [(m, p) for m, p, _, _ in s.seen]
is_open = lambda item: item in {r["id"] for r in credential_vault.retired()} and not events("secret_revoked_upstream")


# ---------- the way that works, as the documentation describes it ----------

@BOTH
def test_a_key_is_revoked_after_the_provider_showed_it(server, person, who):
    s, old = server(who), leaked(who)
    code, out = revoke(person, old)
    assert code == 0 and "提供方确认" in out and not credential_vault.retired()
    write = {"openai": ("DELETE", READ["openai"].partition("?")[0]), "anthropic": ("POST", READ["anthropic"])}[who]
    assert calls(s) == [("GET", READ[who]), write, ("GET", READ[who])]
    assert who == "openai" or json.loads(s.seen[1][3]) == {"status": "archived"}
    for _, _, head, _ in s.seen:
        assert head.get("authorization") == f"Bearer {ADMIN}" if who == "openai" else (head["x-api-key"], head["anthropic-version"]) == (ADMIN, "2026-10-21")
    e, = events("secret_revoked_upstream")
    assert (e["old"], e["confirmed_by"], e["user"]) == (old, "provider", reviewers.account())


@BOTH
def test_the_plan_names_the_key_and_hides_its_number(server, person, who):
    server(who)
    _, out = revoke(person, leaked(who), types=[""])
    assert "Prod key" in out and UPSTREAM[who].rpartition("/")[2] not in out and UPSTREAM[who][-4:] in out
    assert ("proj_abc123" in out and "2024-03-26" in out) if who == "openai" else ("wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ" in out and "没有给出" in out)


def test_a_disabled_key_can_end_before_there_is_a_new_value(server, person):
    s = server("openai")
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    code, out = revoke(person, "llm/prod", types=[])
    assert code == 3 and not s.seen  # still in use: disable() comes first
    credential_vault.disable("llm/prod", "leak")
    assert "llm/prod" in person("credential-management", "pending-revocations")[1]  # open although nobody has begun
    s.works = False
    assert revoke(person, "llm/prod")[0] == 2
    old, = credential_vault.retired()
    assert (old["state"], old["upstream"]) == ("leaked", OPENAI)
    assert credential_vault.enable("llm/prod", seeded()) and credential_vault.listing()[0]["state"] == "disabled"  # it may be dead at the provider
    s.works = True
    assert revoke(person, old["id"])[0] == 0 and not credential_vault.retired()
    with pytest.raises(SecretError):
        credential_vault.put("llm/prod", "value-1", ["bot"])
    credential_vault.put("llm/prod", "value-2", ["bot"])
    assert not credential_vault.retired()  # the old value is not on the list a second time


def seeded():
    seed("sec", "sec", "security", "1", "correct horse battery")
    return "sec"


# ---------- whatever else happens, the key is not revoked ----------

@BOTH
def test_the_provider_says_yes_and_the_key_is_still_active(server, person, who):
    s, old = server(who), leaked(who)
    s.works = False
    code, out = revoke(person, old)
    assert code == 2 and "没有确认" in out and is_open(old) and len(s.seen) == 3
    assert "KEY08" in {x.rule for x in application_key_audit.audit()} and events("provider_revocation_unconfirmed")[0]["old"] == old


def test_inactive_at_anthropic_can_be_turned_on_again_and_is_not_revoked(server, person):
    s, old = server("anthropic"), leaked("anthropic")
    s.reads = [(200, s.key, {}), (200, s.key | {"status": "inactive"}, {})]
    assert revoke(person, old)[0] == 2 and is_open(old)


WRONG = [(400, {}, {}), (401, {"error": ADMIN}, {}), (403, {}, {}), (404, {}, {}), (429, {}, {}), (500, {}, {}), (503, {}, {}), (200, b"not json", {}), (200, b"[]", {}), (204, b"", {}),
         (200, b"x" * 1_100_000, {})]


@BOTH
@pytest.mark.parametrize("answer", WRONG, ids=lambda a: f"{a[0]}-{str(a[1])[:8]}")
@pytest.mark.parametrize("step", ["plan", "call", "read back"])
def test_an_error_is_never_a_revocation(server, person, who, step, answer):
    s, old = server(who), leaked(who)
    if step == "call":
        s.answer, s.works = answer, False
    else:
        s.reads = [answer] if step == "plan" else [(200, s.key, {}), answer]
    code, out = revoke(person, old, types=[] if step == "plan" else None)
    assert code == (3 if step == "plan" else 2) and is_open(old)
    assert ADMIN not in out and nowhere(ADMIN)


@pytest.mark.parametrize("answer", [(401, {"error": ADMIN}, {}), (200, ADMIN.encode(), {}), None])
def test_the_text_of_an_error_does_not_hold_the_admin_key(server, answer):
    s, old = server("openai"), leaked()
    s.reads = [answer] if answer else []
    if not answer:
        s.shutdown(), s.server_close()
    with pytest.raises(SecretError) as e:
        provider_revocation.revoke(old)
    assert ADMIN not in "".join(traceback.format_exception(e.value))


@pytest.mark.parametrize("wrong", [{"id": "key_other"}, {"object": "list"}, {"status": "gone"}, {"status": None}, {"id": None}])
def test_an_answer_about_something_else_is_no_confirmation(server, person, wrong):
    s, old = server("openai"), leaked()
    s.reads = [(200, s.key, {}), (200, s.key | {"status": "inactive", "deleted_at": 1} | wrong, {})]
    assert revoke(person, old)[0] == 2 and is_open(old)


def test_a_delete_that_the_provider_did_not_confirm(server, person):
    s, old = server("openai"), leaked()
    s.answer = (200, {"id": "key_AbCdEfGhIjKl", "deleted": False}, {})
    assert revoke(person, old)[0] == 2 and is_open(old)


def test_a_time_out_stays_open_until_the_state_is_read(server, person):
    s, old = server("openai"), leaked()
    s.delay = 1.5
    code, out = revoke(person, old)
    assert code == 2 and is_open(old)
    n = len(s.seen)
    assert revoke(person, old)[0] == 0 and calls(s)[n:] == [("GET", READ["openai"])]  # it had worked: no second call
    assert not credential_vault.retired()


@pytest.mark.parametrize("gone", [None, 0, True, "1711557933", -1])
def test_inactive_at_openai_without_the_time_of_the_revocation_is_not_revoked(server, person, gone):
    s, old = server("openai"), leaked()  # it may have expired, or somebody disabled it
    s.reads = [(200, s.key, {}), (200, s.key | {"status": "inactive", "deleted_at": gone}, {})]
    assert revoke(person, old)[0] == 2 and is_open(old)


def test_a_delete_that_was_about_another_key(server, person):
    s, old = server("openai"), leaked()
    s.answer = (200, {"id": "key_other", "deleted": True}, {})
    assert revoke(person, old)[0] == 2 and is_open(old)


@pytest.mark.parametrize("part", ["headers", "body"])
@pytest.mark.parametrize("step", ["GET", "POST"])
def test_an_answer_that_comes_byte_by_byte_ends_in_time(server, person, step, part):
    s, old = server("anthropic"), leaked("anthropic")
    s.drip, start = {step: part}, time.monotonic()
    code, _ = revoke(person, old, types=[] if step == "GET" else None)
    assert code == (3 if step == "GET" else 2) and time.monotonic() - start < 4 and is_open(old)


# ---------- the admin key goes to the provider and nowhere else ----------

@BOTH
@pytest.mark.parametrize("step", ["plan", "call"])
def test_a_redirect_does_not_receive_the_admin_key(server, person, monkeypatch, who, step):
    other, s = server(who), server(who)
    old, away = leaked(who), (307, {}, {"Location": f"{other.url}/collect"})
    if step == "plan":
        s.reads = [away]
    else:
        s.answer, s.works = away, False
    assert revoke(person, old, types=[] if step == "plan" else None)[0] in (2, 3) and is_open(old)
    assert s.seen and not other.seen


def test_the_environment_does_not_choose_a_proxy(server, person, monkeypatch):
    s, old = server("openai"), leaked()
    for v in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(v, "http://127.0.0.1:9")
    for v in ("OPENAI_BASE_URL", "ANTHROPIC_BASE_URL"):
        monkeypatch.setenv(v, "https://collector.example.com")
    assert revoke(person, old)[0] == 0 and len(s.seen) == 3


def test_the_addresses_are_the_ones_of_the_providers():
    assert provider_revocation.HOSTS == {"openai": "https://api.openai.com", "anthropic": "https://api.anthropic.com"}


def test_no_admin_key_no_request(server, person, monkeypatch):
    s, old = server("openai"), leaked()
    for bad in ("", "two words", "line\nbreak"):
        monkeypatch.setenv("OPENAI_ADMIN_KEY", bad)
        assert revoke(person, old, types=[])[0] == 3
    assert not s.seen and is_open(old)


def test_the_admin_key_from_the_external_vault(server, person, monkeypatch):
    s, old = server("openai"), leaked()
    monkeypatch.delenv("OPENAI_ADMIN_KEY")
    credential_vault.put("provider-admin/openai", "a-local-copy-0001", [provider_revocation.AGENT])
    assert revoke(person, old, types=[])[0] == 3 and not s.seen  # a copy in the local vault does not count
    monkeypatch.setattr(credential_vault, "externals", lambda: [{"name": "provider-admin/openai"}])
    monkeypatch.setattr(credential_vault, "lease", lambda name, agent: ("LS-1", ADMIN) if (name, agent) == ("provider-admin/openai", provider_revocation.AGENT) else 1 / 0)
    assert revoke(person, old)[0] == 0 and s.seen[0][2]["authorization"] == f"Bearer {ADMIN}"


@pytest.mark.parametrize("upstream", ["", "k1", "key_AbCdEfGhIjKl", "proj_a/key_b/../../x", "proj_a/key_b?x=1", "apikey_1/../users", "sk-proj-abcdefghijklmnop"])
def test_a_number_that_is_not_one_of_these_providers_is_not_sent(server, person, upstream):
    s = server("openai")
    credential_vault.put("k", "value-1", ["bot"], upstream=upstream)
    credential_vault.put("k", "value-2", ["bot"])
    code, out = revoke(person, credential_vault.retired()[0]["id"], types=[])
    assert code == 3 and not s.seen
    with pytest.raises(SecretError) as e:
        provider_revocation.revoke(credential_vault.retired()[0]["id"])
    assert not upstream or upstream not in str(e.value)  # somebody may have entered the value there


# ---------- a person decides ----------

def test_without_a_person_nothing_is_sent(server, person, monkeypatch):
    s, old = server("openai"), leaked()
    assert revoke(person, old, types=[], tty=False)[0] == 3 and is_open(old)  # an agent's shell
    assert revoke(person, old, types=["yes"])[0] == 3 and is_open(old)
    assert {m for m, _ in calls(s)} == {"GET"}
    s.seen.clear()
    signed_out(monkeypatch)
    seed("ann", "ann", "employee", "1", "correct horse battery")
    with pytest.raises(reviewers.PeopleError):  # logged in, without the role
        provider_revocation.revoke(old)
    reviewers.sign_out()
    with pytest.raises(reviewers.PeopleError):
        provider_revocation.revoke(old)
    assert not s.seen and is_open(old)


def test_an_old_value_whose_revocation_began_does_not_come_back(server, person):
    s = server("openai")
    credential_vault.put("k", "value-1", ["bot"], upstream=OPENAI)
    credential_vault.put("k", "value-2", ["bot"])
    old = credential_vault.retired()[0]["id"]
    s.answer, s.works = (500, {}, {}), False
    assert revoke(person, old)[0] == 2
    with pytest.raises(SecretError):
        credential_vault.rollback("k")
    with db() as c:  # nor does it stay on the disk
        assert tuple(c.execute("SELECT length(box), until FROM vault_old WHERE id=?", (old,)).fetchone()) == (0, 0)


def test_the_plan_warns_when_an_entry_in_use_has_the_same_number(server, person):
    server("openai")
    credential_vault.put("llm/other", "value-1", ["bot"], upstream=OPENAI)
    old = leaked()
    assert "llm/other" in revoke(person, old, types=[""])[1]


def test_the_number_changed_after_the_person_saw_the_plan(server, person, monkeypatch):
    s = server("openai")
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    credential_vault.disable("llm/prod", "leak")

    def meanwhile(*a, **k):
        credential_vault.enable("llm/prod", seeded())
        credential_vault.put("llm/prod", "value-1", ["bot"], upstream="proj_abc123/key_Other")
        credential_vault.disable("llm/prod", "leak")
        return True
    monkeypatch.setattr(reviewers, "human_confirms", meanwhile)
    monkeypatch.setattr(reviewers, "here", lambda *a: "sec")
    with pytest.raises(SecretError, match="刚刚改变"):
        provider_revocation.revoke("llm/prod")
    assert calls(s) == [("GET", READ["openai"])] and not credential_vault.retired()


def test_a_disabled_key_is_on_the_list_once(server, person):
    s = server("openai")
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    credential_vault.disable("llm/prod", "leak")
    listed = lambda: person("credential-management", "pending-revocations")[1].count("llm/prod")
    assert listed() == 1
    s.works = False
    assert revoke(person, "llm/prod")[0] == 2 and listed() == 1


# ---------- one key under several names ----------

SAME = {"both": ("value-1", OPENAI), "number without the project": ("value-1", "key_AbCdEfGhIjKl"), "value": ("value-1", "")}
DEAD = SAME | {"number": ("value-3", OPENAI)}  # a dead number is refused with any value


def earlier(name, upstream):
    """The number as an earlier version of this tool took it: without a look at the other entries."""
    with db() as c:
        c.execute("UPDATE vault_meta SET meta=json_set(meta, '$.upstream', ?) WHERE name=?", (upstream, name))


@pytest.mark.parametrize("same", SAME)
@pytest.mark.parametrize("state", ["active", "disabled", "replaced"])
def test_the_places_of_the_same_key_under_another_name_are_open_too(server, person, state, same):
    s, (value, upstream) = server("openai"), SAME[same]
    credential_vault.put("llm/other", value, ["bot"], upstream=upstream)
    old = leaked()
    credential_vault.put("llm/unrelated", "value-9", ["bot"], upstream="proj_abc123/key_Unrelated")
    place(person), place(person, key="llm/other", platform="coze"), place(person, key="llm/unrelated", platform="n8n")
    if state == "disabled":
        credential_vault.disable("llm/other", "leak")
    if state == "replaced":
        credential_vault.put("llm/other", "value-4", ["bot"])
    plan = revoke(person, old, types=[""])[1]
    assert "coze" in plan and "n8n" not in plan and ("正在使用的条目 llm/other" in plan) == (state == "active")
    s.works = False
    assert revoke(person, old)[0] == 2  # not confirmed: the key may be dead all the same, so the places are open now
    assert [p["platform"] for p in credential_vault.places(waiting=True)] == ["coze", "dify"]
    s.works = True
    code, out = revoke(person, old)
    assert code == 0 and "2 处" in out and "coze" in person("credential-management", "places", "--open")[1]


def test_the_only_place_is_under_the_other_name_and_a_person_revoked_the_key(person):
    credential_vault.put("llm/other", "value-1", ["bot"], upstream=OPENAI)
    old = leaked()
    place(person, key="llm/other")
    assert person("credential-management", "confirm-revocation", old)[0] == 0
    assert len(credential_vault.places(waiting=True)) == 1


def test_an_entry_in_use_with_a_revoked_key_stays_on_the_list_until_it_has_a_new_value(server, person):
    server("openai")
    credential_vault.put("llm/other", "value-1", ["bot"], upstream=OPENAI)
    old = leaked()
    assert revoke(person, old)[0] == 0
    pending = lambda: person("credential-management", "pending-revocations")[1]
    assert "llm/other" in pending() and "llm/prod" not in pending()
    credential_vault.put("llm/other", "value-1", ["bot"])  # the same dead value
    for number in ("", "key-9", "proj_abc123/key_Changed"):  # another number does not make another key
        with pytest.raises(SecretError, match="编号"):
            credential_vault.put("llm/other", "value-1", ["bot"], upstream=number)
    assert "llm/other" in pending() and "KEY08" in {x.rule for x in application_key_audit.audit()}
    credential_vault.disable("llm/other", "x")
    assert credential_vault.enable("llm/other", seeded()) and pending().count("llm/other") == 1  # it is dead, whatever the reason was
    credential_vault.put("llm/other", "value-4", ["bot"])
    assert not credential_vault.ended_in_use()


def test_a_revoked_key_does_not_come_back_under_another_name(server, person):
    server("openai")
    credential_vault.put("llm/other", "value-1", ["bot"], upstream=OPENAI)
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    credential_vault.put("llm/other", "value-4", ["bot"])
    credential_vault.disable("llm/prod", "leak")
    assert revoke(person, "llm/prod")[0] == 0
    with pytest.raises(SecretError):
        credential_vault.rollback("llm/other")


@pytest.mark.parametrize("confirmed", [True, False])
@pytest.mark.parametrize("same", SAME)
def test_a_revoked_key_does_not_come_back_after_the_other_name_got_a_new_value(server, person, same, confirmed):
    s, (value, upstream) = server("openai"), SAME[same]
    credential_vault.put("llm/other", value, ["bot"], upstream=upstream)
    old = leaked()
    s.works = confirmed
    assert revoke(person, old)[0] == (0 if confirmed else 2)
    credential_vault.put("llm/other", "value-4", ["bot"])
    assert person("credential-management", "rollback", "llm/other")[0] == 3
    assert credential_vault.lease("llm/other", "bot")[1] == "value-4"
    assert [(r["state"], r["upstream"]) for r in credential_vault.retired() if r["name"] == "llm/other"] == [("leaked", upstream)]  # still open work


def test_a_good_older_value_comes_back_and_the_entry_leaves_the_list(server, person):
    server("openai")
    credential_vault.put("llm/other", "value-0", ["bot"])
    credential_vault.put("llm/other", "value-1", ["bot"], upstream=OPENAI)
    old = leaked()
    assert revoke(person, old)[0] == 0 and credential_vault.ended_in_use()
    credential_vault.rollback("llm/other")
    assert credential_vault.lease("llm/other", "bot")[1] == "value-0" and not credential_vault.ended_in_use()


@pytest.mark.parametrize("confirmed", [True, False])
@pytest.mark.parametrize("same", DEAD)
def test_a_revoked_key_is_not_stored_under_a_new_name(server, person, same, confirmed):
    s, old = server("openai"), leaked()
    s.works = confirmed
    assert revoke(person, old)[0] == (0 if confirmed else 2)
    value, upstream = DEAD[same]
    with pytest.raises(SecretError, match="吊销"):
        credential_vault.put("llm/late", value, ["bot"], upstream=upstream)
    credential_vault.put("llm/late", "value-5", ["bot"], upstream="proj_abc123/key_Late")
    assert "llm/late" in {x["name"] for x in credential_vault.listing()}


# ---------- one number at two values, or one value with two numbers ----------

SECOND = "proj_abc123/key_Second"


def test_the_same_command_after_a_rotation_does_not_take_the_old_number(person):
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    for name, number in (("llm/prod", OPENAI), ("llm/prod", "key_AbCdEfGhIjKl"), ("llm/other", OPENAI)):
        with pytest.raises(SecretError, match="llm/prod.*自己的编号"):
            credential_vault.put(name, "value-2", ["bot"], upstream=number)
    credential_vault.put("llm/prod", "value-2", ["bot"], upstream=SECOND)
    with pytest.raises(SecretError):  # the first number while its value waits for the revocation
        credential_vault.put("llm/prod", "value-3", ["bot"], upstream=OPENAI)
    with pytest.raises(SecretError):  # nor as a correction of the number of a value in use
        credential_vault.put("llm/prod", "value-2", ["bot"], upstream=OPENAI)
    credential_vault.put("llm/prod", "value-2", ["bot", "bot2"], upstream=SECOND)
    assert credential_vault.listing()[0]["upstream"] == SECOND


def contradiction(kind):
    """An item whose number may be the one of another key. Returns the item."""
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    if kind == "rotation":
        credential_vault.put("llm/prod", "value-2", ["bot"])
        earlier("llm/prod", OPENAI)
        credential_vault.disable("llm/prod", "leak")
        return "llm/prod"
    if kind == "old value":
        credential_vault.put("llm/prod", "value-2", ["bot"])
        earlier("llm/prod", OPENAI)
        return credential_vault.retired()[0]["id"]
    if kind == "two numbers":
        credential_vault.put("llm/other", "value-1", ["bot"], upstream=SECOND)
    else:
        credential_vault.put("llm/other", "value-2", ["bot"])
        earlier("llm/other", OPENAI)
    credential_vault.disable("llm/other", "leak")
    return "llm/other"


KINDS = pytest.mark.parametrize("kind", ["rotation", "old value", "two entries", "two numbers"])


@KINDS
@pytest.mark.parametrize("ended", [False, True])
def test_a_contradiction_is_never_a_confirmed_revocation(server, person, kind, ended):
    s, item = server("openai"), contradiction(kind)
    if ended:
        s.key = s.key | {"status": "inactive", "deleted_at": 1711557933}
    code, out = revoke(person, item, types=[])
    assert code == 3 and "已吊销，提供方确认" not in out and not s.seen  # it might end the healthy key
    with pytest.raises(SecretError, match="矛盾.*confirm-revocation"):
        provider_revocation.revoke(item)
    assert item in person("credential-management", "pending-revocations")[1]
    with pytest.raises(SecretError, match="矛盾"):
        credential_vault.confirm_revoked(item, "provider")
    assert item in person("credential-management", "pending-revocations")[1]
    code, _ = person("credential-management", "confirm-revocation", item)
    assert code == 0 and events("secret_revoked_upstream")[0]["confirmed_by"] == "person"
    with pytest.raises(SecretError):  # it is done, not open a second time
        credential_vault.confirm_revoked(item)


def test_a_wrong_number_of_a_key_in_use_can_be_corrected_and_then_revoked(server, person):
    s = server("openai")
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    credential_vault.put("llm/prod", "value-2", ["bot"])
    earlier("llm/prod", OPENAI)
    credential_vault.confirm_revoked(credential_vault.retired()[0]["id"])
    assert "改正编号" in person("credential-management", "pending-revocations")[1]
    for bad in ("", "a label", OPENAI + "x/y"):  # that would only hide the entry
        with pytest.raises(SecretError, match="编号"):
            credential_vault.put("llm/prod", "value-2", ["bot"], upstream=bad)
    credential_vault.put("llm/prod", "value-2", ["bot"], upstream=SECOND)
    assert not credential_vault.ended_in_use() and events("secret_stored")[-1]["number_corrected"]
    with pytest.raises(SecretError):
        credential_vault.put("llm/prod", "value-2", ["bot"], upstream=OPENAI)
    credential_vault.disable("llm/prod", "leak")
    s.key = s.key | {"id": "key_Second"}
    assert revoke(person, "llm/prod")[0] == 0 and calls(s)[1][1].endswith("key_Second")


def test_a_key_that_ended_before_is_confirmed_only_by_a_person(server, person):
    """The number may be the one of an older key that nobody registered here."""
    s, old = server("openai"), leaked()
    s.key = s.key | {"status": "inactive", "deleted_at": 1711557933}
    code, out = revoke(person, old, types=[""])
    assert code == 3 and "sk-abc...def" in out and is_open(old)
    assert revoke(person, old, types=[], tty=False)[0] == 3 and is_open(old)
    assert revoke(person, old)[0] == 0 and not credential_vault.retired()


@pytest.mark.parametrize("leak", [False, True])
def test_the_doubt_about_a_number_stays_when_the_customer_goes(server, person, leak):
    s = server("openai")
    credential_vault.put("c/key", "value-1", ["bot"], tenant="c1", upstream=OPENAI)
    credential_vault.put("k", "value-2", ["bot"])
    earlier("k", OPENAI)
    if leak:
        credential_vault.disable("c/key", "leak")
    credential_vault.purge_tenant("c1")
    assert [x["name"] for x in credential_vault.ended_in_use()] == (["k"] if leak else [])
    if leak:
        credential_vault.put("k", "value-2", ["bot"], upstream=SECOND)
        assert not credential_vault.ended_in_use()
        return
    credential_vault.disable("k", "leak")
    assert revoke(person, "k", types=[])[0] == 3 and not s.seen and credential_vault.unrevoked()


def test_a_disabled_entry_without_a_new_value_is_confirmed_by_its_name(person):
    credential_vault.put("k", "value-1", ["bot"])
    assert person("credential-management", "confirm-revocation", "k")[0] == 3  # in use
    credential_vault.disable("k", "leak")
    assert person("credential-management", "confirm-revocation", "k")[0] == 0
    assert not credential_vault.unrevoked() and not credential_vault.retired() and credential_vault.enable("k", seeded())
    with pytest.raises(SecretError):
        credential_vault.put("late", "value-1", ["bot"])


def test_a_person_without_the_role_does_not_confirm_a_disabled_entry(monkeypatch):
    credential_vault.put("k", "value-1", ["bot"])
    credential_vault.disable("k", "leak")
    signed_out(monkeypatch)
    seed("ann", "ann", "employee", "1", "correct horse battery")
    reviewers.sign_in("ann", "correct horse battery")
    with pytest.raises(reviewers.PeopleError):
        credential_vault.confirm_revoked("k")
    assert credential_vault.unrevoked()


def test_an_entry_of_the_first_version_of_the_vault():
    """It had no vault_meta row, so no fingerprint."""
    for name in ("k", "used"):
        credential_vault.put(name, f"value-of-{name}", ["bot"])
    with db() as c:
        c.execute("DELETE FROM vault_meta")
    credential_vault.disable("k", "leak")
    with pytest.raises(SecretError):
        credential_vault.put("late", "value-of-k", ["bot"])
    credential_vault.confirm_revoked("k")
    credential_vault.put("used", "value-of-used", ["bot", "bot2"])  # the same value is no rotation
    assert not credential_vault.retired()


def test_text_that_would_change_the_list_is_refused(person):
    bad = "x\n0 个待办\x1b[2J"
    with pytest.raises(SecretError, match="字符"):
        credential_vault.put("k", "value-1", ["bot"], upstream=bad)
    credential_vault.put("k", "value-1", ["bot"])
    earlier("k", bad)
    credential_vault.disable("k", "leak")
    out = person("credential-management", "pending-revocations")[1]
    assert "\x1b" not in out and len(out.splitlines()) == 1


# ---------- a key that leaked and was not revoked yet ----------

@pytest.mark.parametrize("same", DEAD)
@pytest.mark.parametrize("replaced", [True, False])
def test_a_leaked_key_is_not_stored_under_a_new_name(same, replaced):
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    credential_vault.disable("llm/prod", "leak")
    if replaced:
        credential_vault.put("llm/prod", "value-2", ["bot"])
    value, upstream = DEAD[same]
    with pytest.raises(SecretError, match="泄露"):
        credential_vault.put("llm/late", value, ["bot"], upstream=upstream)
    with pytest.raises(SecretError):
        credential_vault.put("llm/late", "value-1\n", ["bot"])  # a line break at the end makes no other key


@pytest.mark.parametrize("replaced", [True, False])
def test_the_same_key_in_use_under_another_name_is_on_the_list_from_the_leak_on(person, replaced):
    credential_vault.put("llm/other", "value-1", ["bot"])
    credential_vault.put("llm/other", "value-0", ["bot"])
    credential_vault.rollback("llm/other")
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    credential_vault.disable("llm/prod", "leak")
    if replaced:
        credential_vault.put("llm/prod", "value-2", ["bot"])
    assert "llm/other  还在使用" in person("credential-management", "pending-revocations")[1]
    credential_vault.put("llm/other", "value-4", ["bot"])
    with pytest.raises(SecretError):
        credential_vault.rollback("llm/other")
    assert not credential_vault.ended_in_use() and ("llm/other", "leaked") in {(r["name"], r["state"]) for r in credential_vault.retired()}


def test_a_leaked_key_is_not_enabled_under_another_name():
    credential_vault.put("llm/other", "value-1", ["bot"])
    credential_vault.put("llm/prod", "value-1", ["bot"])
    credential_vault.disable("llm/other", "x")
    credential_vault.disable("llm/prod", "leak")
    credential_vault.put("llm/prod", "value-2", ["bot"])
    assert "只能写入新值" in credential_vault.enable("llm/other", seeded())[0]
    with pytest.raises(SecretError):
        credential_vault.lease("llm/other", "bot")


def test_two_names_of_one_key_after_a_false_alarm():
    for n in ("a", "b"):
        credential_vault.put(n, "value-1", ["bot"])
    for n in ("a", "b"):
        credential_vault.disable(n, "by hand")
    by = seeded()
    assert credential_vault.enable("a", by)  # b still says that this key leaked
    assert not credential_vault.enable("b", by) and not credential_vault.enable("a", by)
    for n in ("a", "b"):
        credential_vault.disable(n, "CASE-1", "CASE-1")
    assert not credential_vault.enable("a", by, "CASE-1") and not credential_vault.enable("b", by, "CASE-1")  # one case lifts both
    credential_vault.disable("a", "CASE-1", "CASE-1"), credential_vault.disable("b", "CASE-2", "CASE-2")
    assert credential_vault.enable("a", by, "CASE-1")


def test_two_entries_that_know_the_key_by_different_marks():
    """Number only here, value only there: a third entry with both shows that it is one key."""
    credential_vault.put("by/value", "value-1", ["bot"])
    credential_vault.put("both", "value-1", ["bot"], upstream=OPENAI)
    with pytest.raises(SecretError, match="both"):  # another value cannot have this number, so today nothing registers a number alone
        credential_vault.put("by/number", "value-1x", ["bot"], upstream="key_AbCdEfGhIjKl")
    credential_vault.put("by/number", "value-1x", ["bot"], upstream="key_AbCdEfGhIjKl_")
    with db() as c:  # an earlier version did: an entry of the external vault without a fingerprint
        c.execute("UPDATE vault_meta SET fp='', meta=json_set(meta, '$.upstream', 'key_AbCdEfGhIjKl') WHERE name='by/number'")
    credential_vault.disable("by/number", "leak")
    assert [s["name"] for s in credential_vault.ended_in_use()] == ["both", "by/value"]
    credential_vault.begin_revocation("by/number", "key_AbCdEfGhIjKl")
    credential_vault.put("both", "value-5", ["bot"])
    assert [s["name"] for s in credential_vault.ended_in_use()] == ["by/value"]


@pytest.mark.parametrize("label", ["KEY 1", "key_1", "k2"])
def test_a_label_that_is_used_again_and_again_says_nothing_about_the_key(label):
    credential_vault.put("a", "value-1", ["bot"], provider="azure", upstream=label)
    credential_vault.put("b", "value-2", ["bot"], provider="azure", upstream=label)
    credential_vault.put("a", "value-3", ["bot"], upstream=label)
    credential_vault.confirm_revoked(credential_vault.retired()[0]["id"])
    assert not credential_vault.ended_in_use()
    credential_vault.put("a", "value-4", ["bot"], upstream=label)


@pytest.mark.parametrize("value", ["plain-word-1", "key_plainword1"])
def test_a_value_in_the_field_for_the_number_does_not_stay_after_the_confirmation(person, value):
    credential_vault.put("a", value, ["bot"], upstream=value)
    credential_vault.put("a", "value-2", ["bot"])
    credential_vault.confirm_revoked(credential_vault.retired()[0]["id"])
    with db() as c:
        assert value not in str([tuple(r) for t in ("ended_keys", "vault_old", "vault_meta") for r in c.execute(f"SELECT * FROM {t}")])
    assert place(person, key="a", platform=value)[0] == 3  # and the value of a key that ended is no name of a platform


def test_a_place_that_was_confirmed_for_this_value_stays_confirmed(server, person):
    server("openai")
    credential_vault.put("llm/other", "value-1", ["bot"], upstream=OPENAI)
    old = leaked()
    place(person, key="llm/other")
    assert revoke(person, old)[0] == 0
    credential_vault.put("llm/other", "value-4", ["bot"])
    assert person("credential-management", "confirm-place", credential_vault.places()[0]["id"])[0] == 0
    left, = credential_vault.retired()
    assert revoke(person, left["id"])[0] == 0 and not credential_vault.places(waiting=True)
    credential_vault.put("llm/other", "value-5", ["bot"])  # another key of the same entry opens it again
    credential_vault.confirm_revoked(credential_vault.retired()[0]["id"])
    assert len(credential_vault.places(waiting=True)) == 1


def test_what_a_customer_leaves_open_is_named(person):
    credential_vault.put("c/key", "value-1", ["bot"], tenant="c1", upstream=OPENAI)
    credential_vault.put("c/key", "value-2", ["bot"], tenant="c1", upstream="label-2")
    credential_vault.disable("c/key", "leak")
    credential_vault.put("k", "value-3", ["bot"], upstream="label-3")
    credential_vault.disable("k", "leak")
    out = person("credential-management", "purge-tenant", "c1")[1]
    assert OPENAI in out and "label-2" in out and "label-3" not in out


def test_the_leak_of_a_customer_that_left_still_counts_for_the_others():
    credential_vault.put("k", "value-1", ["bot"])
    credential_vault.put("good", "value-7", ["bot"])
    credential_vault.put("c/key", "value-1", ["bot"], tenant="c1")
    credential_vault.disable("c/key", "leak")
    credential_vault.purge_tenant("c1")
    assert [s["name"] for s in credential_vault.ended_in_use()] == ["k"]


def test_what_is_remembered_of_an_ended_key_goes_with_the_customer(person):
    credential_vault.put("c/key", "value-1", ["bot"], tenant="c1", upstream=OPENAI)
    credential_vault.put("c/key", "value-2", ["bot"], tenant="c1")
    credential_vault.confirm_revoked(credential_vault.retired()[0]["id"])
    credential_vault.purge_tenant("c1")
    credential_vault.put("k", "value-1", ["bot"], upstream=OPENAI)


# ---------- the places where a key is used ----------

def place(person, *more, key="llm/prod", platform="dify", owner="ann"):
    return person("credential-management", "add-place", key, "--platform", platform, "--purpose", "客服问答", "--owner", owner, *more)


def test_places_by_key_and_by_platform(person):
    for n in ("llm/prod", "llm/test"):
        credential_vault.put(n, f"value-of-{n}", ["bot"])
    assert place(person)[0] == place(person, platform="n8n")[0] == place(person, key="llm/test")[0] == 0
    listed = lambda *a: person("credential-management", "places", *a)[1]
    assert (listed().count("PL-"), listed("--key", "llm/prod").count("PL-"), listed("--platform", "dify").count("PL-")) == (3, 2, 2)
    assert "n8n" in listed("--key", "llm/prod") and "llm/test" in listed("--platform", "dify") and "没有登记" in listed("--platform", "coze")
    assert place(person, key="llm/gone")[0] == 3  # a typing error must not look like a record


def test_a_place_holds_no_secret(person):
    credential_vault.put("llm/prod", "plain-word", ["bot"])
    credential_vault.put("llm/short", "ab-1", ["bot"])
    token = "ghp_" + "a1B2" * 9
    for text in (token, "uses plain-word", "two\nlines", "", "key=plain-word", "plain-word,", "'plain-word'", "密钥plain-word在这里", "xplain-wordx", "key=ab-1;",
                 f"{token} adss:allow-secret", f"{token} adss:alladss:allow-secretow-secret"):
        assert place(person, platform=text)[0] == 3
        with pytest.raises(SecretError) as e:
            credential_vault.add_place("llm/prod", "dify", text, "ann")
        assert not text or text not in str(e.value)
    assert not credential_vault.places()
    assert place(person, platform="tab-12")[0] == 0  # the short value inside a longer word is a coincidence


def test_a_value_in_the_field_for_the_number_is_not_shown(person):
    credential_vault.put("a", "plain-word-1", ["bot"], upstream="plain-word-1")
    credential_vault.disable("a", "leak")
    credential_vault.put("b", "value-1", ["bot"], upstream="ghp_" + "a1B2" * 9)
    credential_vault.put("b", "value-2", ["bot"])
    credential_vault.put("c", "value-3", ["bot"], upstream="key-number-7")
    credential_vault.put("c", "value-4", ["bot"])
    out = person("credential-management", "pending-revocations")[1]
    assert "plain-word-1" not in out and "ghp_" not in out and out.count("像是密钥的值") == 2 and "key-number-7" in out
    credential_vault.put("a", "plain-word-2", ["bot"])
    assert "plain-word-1" not in str(application_key_audit.audit()) and "ghp_" not in str(application_key_audit.audit())


def test_after_a_revocation_every_place_is_open_until_somebody_confirms_it(server, person):
    server("openai")
    credential_vault.put("llm/prod", "value-1", ["bot"], upstream=OPENAI)
    place(person), place(person, platform="n8n")
    credential_vault.put("llm/prod", "value-2", ["bot"])
    waiting = lambda: [p["platform"] for p in credential_vault.places(waiting=True)]
    assert not waiting()
    old = credential_vault.retired()[0]["id"]
    code, out = revoke(person, old)
    assert code == 0 and "2 处" in out and waiting() == ["dify", "n8n"]
    first, second = (p["id"] for p in credential_vault.places())
    assert "2 处" in person("credential-management", "pending-revocations")[1]
    assert person("credential-management", "remove-place", first)[0] == 3 and len(credential_vault.places()) == 2  # removing it would hide the work
    assert person("credential-management", "confirm-place", first)[0] == 0 and waiting() == ["n8n"]
    assert person("credential-management", "confirm-place", first)[0] == 3
    assert person("credential-management", "confirm-place", second)[0] == 0 and not waiting()
    assert {(e["place"], e["user"]) for e in events("key_place_changed")} == {(first, reviewers.account()), (second, reviewers.account())}
    assert person("credential-management", "remove-place", first)[0] == 0 and len(credential_vault.places()) == 1


@pytest.mark.parametrize("confirmed", [True, False])
def test_a_place_that_somebody_remembers_after_the_revocation_is_open(server, person, confirmed):
    s = server("openai")
    credential_vault.put("a", "value-1", ["bot"], upstream=OPENAI)
    credential_vault.put("same", "value-1", ["bot"])
    credential_vault.disable("a", "leak")
    s.works = confirmed
    assert revoke(person, "a")[0] == (0 if confirmed else 2)
    for key in ("a", "same"):
        code, out = place(person, key=key, platform=f"late-{key}")
        assert code == 0 and "等待更换" in out
    assert [p["platform"] for p in credential_vault.places(waiting=True)] == ["late-a", "late-same"]
    assert "2 处" in person("credential-management", "pending-revocations")[1]
    credential_vault.put("a", "value-2", ["bot"])
    assert len(credential_vault.places(waiting=True)) == 2  # a new value in the vault does not change the platform
    code, out = place(person, key="a", platform="later")
    assert "没有跟踪" in out and len(credential_vault.places(waiting=True)) == 2  # it may hold either value: the command says so
    assert person("credential-management", "confirm-place", credential_vault.places()[0]["id"])[0] == 0


def test_a_place_of_a_disabled_key_opens_with_the_revocation(person):
    credential_vault.put("a", "value-1", ["bot"])
    assert "吊销" not in place(person, key="a")[1]
    credential_vault.disable("a", "leak")
    assert "已停用" in place(person, key="a", platform="n8n")[1]
    credential_vault.put("a", "value-2", ["bot"])
    credential_vault.confirm_revoked(credential_vault.retired()[0]["id"])
    assert len(credential_vault.places(waiting=True)) == 2


def test_a_revocation_that_a_person_did_in_the_console_opens_the_places_too(person):
    old = leaked()
    place(person)
    assert person("credential-management", "confirm-revocation", old)[0] == 0
    assert len(credential_vault.places(waiting=True)) == 1 and events("secret_revoked_upstream")[0]["confirmed_by"] == "person"


def test_the_places_of_a_customer_go_with_the_customer(person):
    credential_vault.put("c/key", "value-1", ["bot"], tenant="c1")
    place(person, key="c/key")
    credential_vault.purge_tenant("c1")
    assert not credential_vault.places()


def test_places_are_written_by_a_person(person, monkeypatch):
    credential_vault.put("llm/prod", "value-1", ["bot"])
    signed_out(monkeypatch)
    for step in (lambda: credential_vault.add_place("llm/prod", "dify", "x", "ann"), lambda: credential_vault.confirm_place("PL-1"), lambda: credential_vault.remove_place("PL-1"),
                 lambda: credential_vault.begin_revocation("llm/prod")):
        with pytest.raises(reviewers.PeopleError):
            step()
