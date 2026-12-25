"""The results of a check reach another system once, also when it was away, and the check never waits for it or fails with it."""
import json
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from inspection_runtime import code_owners, result_outlet, tool_links
from inspection_runtime.data_types import Finding, Severity
from inspection_runtime.finding_output import conclude
from inspection_runtime.state_store import Audit, db

SECRET = "a-secret-of-the-test"
BAD = Finding("X001", Severity.HIGH, "title", "a.py", 3, "key = 'value of the code'", "OUT-07")
LOW = Finding("X002", Severity.LOW, "small", "b.py", 1, "", "")


class Receiver:
    """A consumer that drops what it has seen, by the number of the envelope."""

    def __init__(self, port=0):
        self.raw, self.seen, self.tickets, self.answer, me = [], {}, {}, 200, self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["content-length"]))
                me.raw.append((self.command, self.path, dict(self.headers), body))
                if me.answer == 200:
                    me.seen[self.headers.get("webhook-id") or len(me.raw)] = json.loads(body)
                data = json.dumps({"iid": len(me.raw)}).encode()
                self.send_response(me.answer), self.send_header("content-length", str(len(data))), self.end_headers(), self.wfile.write(data)
            do_PUT = do_POST

            def log_message(self, *a):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown(), self.server.server_close()


@pytest.fixture
def receiver():
    r = Receiver()
    yield r
    r.stop()


@pytest.fixture
def outlet(tmp_path, monkeypatch):
    def configure(**cfg):
        p = tmp_path / "outlet.yaml"
        p.write_text(yaml.safe_dump(cfg), "utf-8")
        monkeypatch.setenv("RESULT_OUTLET", str(p)), monkeypatch.setenv("RESULT_OUTLET_SECRET", SECRET)
    return configure


hook = lambda port: {"url": f"http://127.0.0.1:{port}/hook", "secret_env": "RESULT_OUTLET_SECRET"}
states = lambda: {(r["sink"], r["state"]): r["n"] for r in result_outlet.status()}


def later():
    """The time of the next try has come."""
    with db() as c:
        c.execute("UPDATE result_outbox SET due=0")


# ---------- the envelope ----------

def test_a_check_sends_who_looked_at_what_and_what_was_found(outlet, receiver, capsys):
    outlet(webhook=hook(receiver.port))
    assert conclude([BAD, LOW], "demo", "the target", version="v1") == 2
    (env,) = receiver.seen.values()
    assert {k: env[k] for k in ("envelope_version", "tool", "object", "version", "result", "covered", "closed")} == {
        "envelope_version": 1, "tool": "demo", "object": "the target", "version": "v1", "result": "reject", "covered": ["rule"], "closed": []}
    assert env["id"] == Audit().read()[-1]["run"], "the envelope and the audit log name the same run"
    f = env["findings"][0]
    assert f.keys() == {"id", "rule", "severity", "title", "file", "line", "control", "owner", "owner_from", "source"} and (f["rule"], f["severity"]) == ("X001", "HIGH")
    assert b"value of the code" not in receiver.raw[0][3], "code does not leave"
    assert "✅" not in capsys.readouterr().err


def test_the_number_of_a_finding_stays_when_lines_move(outlet, receiver):
    outlet(webhook=hook(receiver.port))
    for line in (3, 30):
        conclude([Finding(**{**BAD.__dict__, "line": line})], "demo", "t")
    conclude([BAD, BAD], "demo", "t"), conclude([BAD], "demo", "other")
    one, two, both, other = ([f["id"] for f in e["findings"]] for e in receiver.seen.values())
    assert one == two and len(set(both)) == 2 and both[0] == one[0] and other != one


def test_nothing_is_kept_without_an_outlet(monkeypatch):
    monkeypatch.delenv("RESULT_OUTLET", raising=False)
    conclude([BAD], "demo", "t")
    assert result_outlet.status() == []


# ---------- the receiver is away ----------

def test_a_receiver_that_was_away_gets_everything_once(outlet, capsys):
    first = Receiver()
    first.stop()
    outlet(webhook=hook(first.port))
    assert [conclude([BAD], "demo", "t"), conclude([], "demo", "u")] == [2, 0], "the check has its own result"
    assert "已经保存" in capsys.readouterr().err and states() == {("webhook", "waiting"): 2}
    back = Receiver(first.port)
    try:
        later()
        assert result_outlet.main(["send"]) == 0 and [e["object"] for e in back.seen.values()] == ["t", "u"]
        assert result_outlet.main(["send"]) == 0 and len(back.raw) == 2, "what arrived is not sent again"
    finally:
        back.stop()


def test_an_answer_that_was_lost_makes_a_second_copy_with_the_same_number(outlet, receiver):
    """The receiver took it and the sender did not learn that: at least once, never silently lost."""
    outlet(webhook=hook(receiver.port))
    receiver.answer = 500
    conclude([BAD], "demo", "t")
    receiver.answer = 200
    later(), result_outlet.main(["send"])
    assert len(receiver.raw) == 2 and len({r[2]["webhook-id"] for r in receiver.raw}) == 1 and len(receiver.seen) == 1


def test_only_an_answer_counts_as_a_try(outlet, receiver):
    outlet(webhook=hook(receiver.port))
    receiver.answer = 503
    conclude([], "demo", "t")
    for _ in range(result_outlet.MAX_TRIES):
        later(), result_outlet.main(["send"])
    assert states() == {("webhook", "refused"): 1} and Audit().read()[-1]["event"] == "result_undelivered"
    receiver.answer = 200
    assert result_outlet.main(["retry"]) == 0 and len(receiver.seen) == 1
    receiver.stop()
    conclude([], "demo", "t")
    for _ in range(result_outlet.MAX_TRIES + 5):
        later(), result_outlet.main(["send"])
    assert states()[("webhook", "waiting")] == 1, "a weekend without a receiver loses nothing"


def test_one_refused_row_does_not_stop_the_next(outlet, receiver):
    outlet(webhook=hook(receiver.port))
    receiver.answer = 422
    conclude([], "demo", "t")
    receiver.answer = 200
    conclude([], "demo", "u")
    assert states() == {("webhook", "refused"): 1, ("webhook", "sent"): 1}


@pytest.mark.parametrize("cfg,says", [
    ({"webhook": {"url": "http://example.com/x", "secret_env": "RESULT_OUTLET_SECRET"}}, "https"), ({"webhook": {"url": "https://u:p@example.com/x", "secret_env": "RESULT_OUTLET_SECRET"}}, "账号"),
    ({"webhook": {"url": "https://example.com/x", "secret_env": "NOT_SET"}}, "NOT_SET"), ({"mail": 1}, "未知的出口"), ({}, "没有写任何出口"), ({"tickets": {"close": {}}}, "tickets 要有 open")])
def test_a_wrong_configuration_is_said_and_does_not_change_the_check(outlet, capsys, cfg, says):
    outlet(**cfg)
    assert conclude([BAD], "demo", "t") == 2
    assert says in capsys.readouterr().err


def test_a_redirect_is_not_followed(outlet, receiver):
    outlet(webhook=hook(receiver.port))
    receiver.answer = 302
    conclude([], "demo", "t")
    assert len(receiver.raw) == 1 and states() == {("webhook", "waiting"): 1}


# ---------- the sinks ----------

def test_the_signature_covers_the_number_the_time_and_the_body(outlet, receiver):
    outlet(webhook=hook(receiver.port))
    conclude([], "demo", "t")
    _, _, h, body = receiver.raw[0]
    make = lambda secret=SECRET, i=h["webhook-id"], at=h["webhook-timestamp"], b=body: result_outlet.signature(secret, i, at, b)
    assert h["webhook-signature"] == make() and len({make(), make("x"), make(i="y"), make(at="1"), make(b=b"{}")}) == 5


def test_the_signature_is_the_one_of_standard_webhooks():
    """The example in the specification of Standard Webhooks."""
    assert result_outlet.signature("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330", b'{"test": 2432232314}') == "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="


def test_the_file_has_one_line_for_each_run(outlet, tmp_path):
    outlet(file=str(tmp_path / "deep/results.jsonl"))
    conclude([BAD], "demo", "t"), conclude([], "demo", "t")
    lines = [json.loads(x) for x in (tmp_path / "deep/results.jsonl").read_text("utf-8").splitlines()]
    assert [len(x["findings"]) for x in lines] == [1, 0] and lines[1]["closed"] == [lines[0]["findings"][0]["id"]]
    assert (tmp_path / "deep/results.jsonl").stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("answer,left,state", [(None, 0, "sent"), ("no such topic", 0, "waiting"), (None, 1, "waiting")])
def test_kafka_with_a_stand_in_for_the_producer(outlet, monkeypatch, answer, left, state):
    """Not a real Kafka: the stand-in has the three calls that the documentation of confluent-kafka describes."""
    made = []

    class Producer:
        def __init__(self, config):
            self.config, self.calls = config, []
            made.append(self)

        def produce(self, topic, value=None, key=None, on_delivery=None):
            self.calls.append((topic, json.loads(value), key))
            self.done = on_delivery

        def flush(self, timeout):
            if not left:
                self.done(answer, None)
            return left
    monkeypatch.setitem(sys.modules, "confluent_kafka", types.SimpleNamespace(Producer=Producer))
    outlet(kafka={"topic": "results", "config": {"bootstrap.servers": "k:9093"}})
    conclude([BAD], "demo", "t")
    (topic, body, key), = made[0].calls
    assert topic == "results" and key.decode() == body["id"] and made[0].config["bootstrap.servers"] == "k:9093" and states() == {("kafka", state): 1}


def test_a_missing_kafka_package_says_what_to_install(outlet, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "confluent_kafka", None)
    outlet(kafka={"topic": "results", "config": {}})
    assert conclude([], "demo", "t") == 0
    said = capsys.readouterr().err
    assert tool_links.EXTRAS["confluent-kafka"] in said and states() == {("kafka", "waiting"): 1}


# ---------- tickets ----------

def tickets(port, name):
    from tool_testing.places import TOOLS
    text = (TOOLS / "examples" / name).read_text("utf-8")
    for host in ("https://gitlab.example.com", "https://tickets.corp.example.com"):
        text = text.replace(host, f"http://127.0.0.1:{port}")
    return yaml.safe_load(text)


def test_a_gitlab_issue_closes_only_when_a_run_does_not_find_it_again(outlet, receiver, monkeypatch):
    monkeypatch.setenv("TICKET_TOKEN", "t")
    outlet(**tickets(receiver.port, "tickets-gitlab-issue.yaml"))
    conclude([BAD, LOW], "demo", "t"), conclude([BAD, LOW], "demo", "t"), conclude([LOW], "demo", "other"), conclude([LOW], "demo", "t"), conclude([], "demo", "t"), conclude([BAD], "demo", "t")
    did = [(m, p.removeprefix("/api/v4/projects/123/issues"), json.loads(b).get("state_event", "new")) for m, p, _, b in receiver.raw]
    assert did == [("POST", "", "new"), ("PUT", "/1", "reopen"), ("PUT", "/1", "close"), ("POST", "", "new")], "somebody who closes the issue by hand gets it back with the next run"
    assert receiver.raw[0][2]["PRIVATE-TOKEN"] == "t" and "X001" in json.loads(receiver.raw[0][3])["title"]


def test_the_generic_ticket_carries_the_number_of_the_finding(outlet, receiver, monkeypatch):
    monkeypatch.setenv("TICKET_AUTHORIZATION", "Bearer t")
    outlet(**tickets(receiver.port, "tickets-generic-json.yaml"))
    conclude([BAD], "demo", "t"), conclude([], "demo", "t")
    opened, closed = (json.loads(r[3]) for r in receiver.raw)
    assert opened["key"] == closed["key"] and (opened["state"], closed["state"]) == ("open", "closed")


def test_text_of_a_repository_stays_inside_its_place_in_a_ticket(outlet, receiver, monkeypatch):
    monkeypatch.setenv("TICKET_TOKEN", "t")
    outlet(**tickets(receiver.port, "tickets-gitlab-issue.yaml"))
    conclude([Finding("X001", Severity.HIGH, "t", "a`\n/close\n{owner}.py", 1, "", "")], "demo", "t")
    text = json.loads(receiver.raw[0][3])["description"]
    assert "\n/close" not in text and "a'" in text and "{owner}.py" in text


def test_a_run_that_did_not_look_everywhere_closes_nothing(outlet, tmp_path):
    outlet(file=str(tmp_path / "r.jsonl"))
    f = {"id": "f1", "rule": "CWE-1", "severity": "HIGH", "title": "", "file": "a.py", "line": 1, "control": "", "owner": "", "owner_from": "", "source": "ai"}
    n = iter(range(9))
    run = lambda found, covered, basis: result_outlet.publish(lambda: result_outlet.envelope(f"R{next(n)}", "mr", "p!1", "pass", found, "c", covered), {"a.py": basis})
    run([f], ("rule", "ai"), "one"), run([], ("rule",), "two"), run([], ("rule", "ai"), "one"), run([], ("rule", "ai"), "two")
    assert [json.loads(x)["closed"] for x in (tmp_path / "r.jsonl").read_text().splitlines()] == [[], [], [], ["f1"]], "a model that says nothing about the same code did not repair it"


# ---------- owners ----------

OWNERS = """* @admin
!pom.xml
[Docs] @docs-team
docs/
README.md
[Database][2] @database-team @agarcia
model/db/
model/db/database-setup.md @docs-team
^[Ruby]
*.rb @ruby-owner
/config/**/*.rb @ops
/lib/* @lib
[docs]
/top\\ level/ jane@example.com
"""


@pytest.mark.parametrize("file,want", [
    ("a.py", ["@admin"]), ("pom.xml", []), ("sub/pom.xml", []), ("docs/x/y.md", ["@admin", "@docs-team"]), ("sub/docs/y.md", ["@admin", "@docs-team"]), ("README.md", ["@admin", "@docs-team"]),
    ("model/db/a.sql", ["@admin", "@database-team", "@agarcia"]), ("model/db/database-setup.md", ["@admin", "@docs-team"]), ("x/a.rb", ["@admin", "@ruby-owner"]), ("config/a/b.rb", ["@admin", "@ops"]),
    ("lib/a.py", ["@admin", "@lib"]), ("lib/x/a.py", ["@admin"]), ("top level/a", ["@admin", "jane@example.com"])])
def test_owners_by_the_rules_of_gitlab(file, want):
    assert code_owners.owners(OWNERS, file) == want


def test_the_owner_of_a_file_is_in_the_envelope(outlet, receiver, tmp_path):
    import subprocess
    outlet(webhook=hook(receiver.port))
    repo = tmp_path / "repo"
    (repo / "deploy").mkdir(parents=True), (repo / "docs").mkdir()
    (repo / "docs/CODEOWNERS").write_text("* @all\n/deploy/ @platform\n")
    subprocess.run(["git", "init", "-q", repo], check=True)
    subprocess.run(["git", "-C", repo, "-c", "user.name=a", "-c", "user.email=a@b.example", "-c", "commit.gpgsign=false", "commit", "-qm", "x", "--allow-empty"], check=True)
    conclude([BAD], "demo", str(repo / "deploy"))
    (env,) = receiver.seen.values()
    assert (env["findings"][0]["owner"], env["findings"][0]["owner_from"]) == ("@platform", "code_owners") and len(env["version"].removesuffix("-dirty")) == 40
