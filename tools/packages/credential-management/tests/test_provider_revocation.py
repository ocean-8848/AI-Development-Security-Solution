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
from inspection_runtime.state_store import Audit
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
        s.seen, s.reads, s.answer, s.works, s.delay, s.key = [], [], None, True, 0, KEY[who]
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
    return credential_vault.retired()[0]["id"]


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
    assert revoke(person, old, types=[])[0] == 0 and calls(s)[n:] == [("GET", READ["openai"])]  # it had worked: no second call
    assert not credential_vault.retired()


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


def test_the_plan_warns_when_an_entry_in_use_has_the_same_number(server, person):
    server("openai")
    old = leaked()
    credential_vault.put("llm/other", "value-3", ["bot"], upstream=OPENAI)
    assert "llm/other" in revoke(person, old, types=[""])[1]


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
    for text in ("ghp_" + "a1B2" * 9, "uses plain-word", "two\nlines", ""):
        assert place(person, platform=text)[0] == 3
        with pytest.raises(SecretError) as e:
            credential_vault.add_place("llm/prod", "dify", text, "ann")
        assert not text or text not in str(e.value)
    assert not credential_vault.places()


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
