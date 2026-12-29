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
    def configure(internal_hosts=("127.0.0.1",), **cfg):  # the switch for a receiver on this computer
        p = tmp_path / "outlet.yaml"
        p.write_text(yaml.safe_dump(cfg | {"internal_hosts": list(internal_hosts)}), "utf-8")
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
    assert result_outlet.main(["retry"]) == 3, "a person does that, see test_result_retry.py"
    result_outlet.again("sec", types.SimpleNamespace(require=lambda *a: {})), result_outlet.main(["send"])
    assert len(receiver.seen) == 1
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


# ---------- where the results may go ----------

INSIDE = ["127.0.0.1", "10.0.0.1", "172.16.0.9", "192.168.1.1", "169.254.169.254", "168.63.129.16", "100.100.100.200", "0.0.0.0", "[::1]", "[::]", "[fd00:ec2::254]", "[fe80::1]", "[::ffff:127.0.0.1]",
          "[::ffff:169.254.169.254]", "[64:ff9b::a00:1]", "[2002:7f00:1::]", "localhost", "a.localhost", "LOCALHOST.", "2130706433", "0x7f000001", "127.1"]
answers = lambda *ips: lambda host, port, *a, **k: [(2, 1, 6, "", (ip, port)) for ip in ips]


@pytest.mark.parametrize("host", INSIDE)
@pytest.mark.parametrize("where", ["webhook", "tickets", "kafka"])
def test_an_address_inside_is_refused_when_it_is_read(outlet, monkeypatch, capsys, host, where):
    sent = []
    monkeypatch.setattr("httpx2.Client.request", lambda self, *a, **k: sent.append(a))
    url = f"https://{host}:8443/hook"
    outlet((), **{where: {"webhook": {"url": url, "secret_env": "RESULT_OUTLET_SECRET"}, "tickets": {"open": {"url": url}}, "kafka": {"topic": "t", "config": {"bootstrap.servers": f"SSL://{host}:9093"}}}[where]})
    assert conclude([BAD], "demo", "t") == 2 and "internal_hosts" in capsys.readouterr().err
    assert result_outlet.status() == [] and not sent


@pytest.mark.parametrize("ips", [("127.0.0.1",), ("10.1.2.3",), ("169.254.169.254",), ("fd00::1",), ("93.184.216.34", "10.1.2.3")])
def test_a_name_that_leads_inside_is_refused_when_it_is_sent(outlet, monkeypatch, capsys, ips):
    sent = []
    monkeypatch.setattr(result_outlet.socket, "getaddrinfo", answers(*ips))
    monkeypatch.setattr("httpx2.Client.request", lambda self, *a, **k: sent.append(a))
    outlet((), webhook={"url": "https://results.example.com/x", "secret_env": "RESULT_OUTLET_SECRET"})
    conclude([BAD], "demo", "t")
    assert states() == {("webhook", "refused"): 1} and not sent and Audit().read()[-1]["event"] == "result_undelivered"


def test_the_connection_goes_to_the_address_that_was_checked(outlet, monkeypatch):
    """The name is asked for once. A server of names that answers the second question in another way changes nothing."""
    import httpx2
    asked, sent = [], []
    monkeypatch.setattr(result_outlet.socket, "getaddrinfo", lambda host, port, **k: asked.append(host) or answers("93.184.216.34" if len(asked) == 1 else "127.0.0.1")(host, port))
    monkeypatch.setattr("httpx2.Client.request", lambda self, method, url, **k: sent.append((str(url), k["headers"]["host"], k["extensions"]["sni_hostname"])) or httpx2.Response(200))
    outlet((), webhook={"url": "https://results.example.com:8443/x?a=1", "secret_env": "RESULT_OUTLET_SECRET"})
    conclude([BAD], "demo", "t")
    assert sent == [("https://93.184.216.34:8443/x?a=1", "results.example.com:8443", "results.example.com")] and asked == ["results.example.com"]


def test_the_certificate_is_asked_for_the_name_and_not_for_the_address(outlet, tmp_path, monkeypatch):
    """A real TLS connection on this computer, to an address that was resolved before."""
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    start = datetime.datetime(2020, 1, 1)
    monkeypatch.setattr(result_outlet.socket, "getaddrinfo", answers("127.0.0.1"))
    for name, state in (("results.corp.example", "sent"), ("other.corp.example", "waiting")):
        key, who = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        cert = x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(1).not_valid_before(start).not_valid_after(start.replace(year=2090)) \
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False).add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256())
        pem = tmp_path / f"{name}.pem"
        pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
        r = Receiver()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem)
        r.server.socket = context.wrap_socket(r.server.socket, server_side=True)
        monkeypatch.setenv("SSL_CERT_FILE", str(pem))
        outlet(["results.corp.example"], webhook={"url": f"https://results.corp.example:{r.port}/x", "secret_env": "RESULT_OUTLET_SECRET"})
        conclude([], "demo", name)
        r.stop()
        assert states()[("webhook", state)] == 1 and bool(r.seen) == (state == "sent")


class Proxy:
    """Writes down who asks to go where, and refuses."""

    def __init__(self):
        self.asked, me = [], self

        class H(BaseHTTPRequestHandler):
            def do_CONNECT(self):
                me.asked.append(self.path)
                self.send_response(502), self.send_header("content-length", "0"), self.end_headers()
            do_POST = do_CONNECT

            def log_message(self, *a):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def proxy():
    p = Proxy()
    yield p
    p.server.shutdown(), p.server.server_close()


@pytest.fixture
def proxy_variables(proxy, monkeypatch):
    for v in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(v, proxy.url), monkeypatch.setenv(v.lower(), proxy.url)
    monkeypatch.delenv("NO_PROXY", raising=False), monkeypatch.delenv("no_proxy", raising=False)


def test_the_proxy_variables_of_the_process_change_nothing(outlet, receiver, proxy, proxy_variables, monkeypatch):
    outlet(webhook=hook(receiver.port))
    conclude([BAD], "demo", "t")
    assert len(receiver.seen) == 1 and not proxy.asked
    monkeypatch.setattr(result_outlet.socket, "getaddrinfo", answers("127.0.0.1"))  # https: nobody answers TLS there, but the connection goes there and not to the proxy
    outlet(["results.corp.example"], webhook={"url": f"https://results.corp.example:{receiver.port}/x", "secret_env": "RESULT_OUTLET_SECRET"})
    conclude([BAD], "demo", "u")
    assert not proxy.asked


def test_a_proxy_that_the_administrator_wrote_is_used_and_gets_the_name(outlet, proxy, monkeypatch, capsys):
    real = result_outlet.socket.getaddrinfo

    def names(host, port, *a, **k):
        if host == "results.example.com":
            raise OSError("a computer behind a proxy cannot resolve this")
        return real(host, port, *a, **k)
    monkeypatch.setattr(result_outlet.socket, "getaddrinfo", names)
    target = {"url": "https://results.example.com/x", "secret_env": "RESULT_OUTLET_SECRET"}
    outlet(proxy=proxy.url, webhook=target)
    conclude([BAD], "demo", "t")
    assert proxy.asked == ["results.example.com:443"] and states() == {("webhook", "waiting"): 1}
    outlet((), proxy=proxy.url, webhook=target)
    conclude([BAD], "demo", "u")
    assert "internal_hosts" in capsys.readouterr().err and len(proxy.asked) == 1, "a proxy inside must be named, too"


def test_a_proxy_does_not_open_an_address_that_is_not_allowed_and_inside_goes_directly(outlet, receiver, proxy, monkeypatch):
    outlet(proxy=proxy.url, webhook=hook(receiver.port))
    conclude([BAD], "demo", "t")
    assert len(receiver.seen) == 1 and not proxy.asked
    real = result_outlet.socket.getaddrinfo
    monkeypatch.setattr(result_outlet.socket, "getaddrinfo", lambda host, port, *a, **k: answers("10.1.2.3")(host, port) if host == "results.example.com" else real(host, port, *a, **k))
    outlet(proxy=proxy.url, webhook={"url": "https://results.example.com/x", "secret_env": "RESULT_OUTLET_SECRET"})
    conclude([BAD], "demo", "u")
    assert states()[("webhook", "refused")] == 1 and not proxy.asked


@pytest.mark.parametrize("url", ["https://proxy.example.com:1", "http://proxy.example.com", "http://user:pw@proxy.example.com:1", "http://169.254.169.254:80", "proxy.example.com:3128"])
def test_a_proxy_is_an_address_without_an_account(outlet, capsys, url):
    outlet((), proxy=url, webhook={"url": "https://results.example.com/x", "secret_env": "RESULT_OUTLET_SECRET"})
    conclude([BAD], "demo", "t")
    assert "没有送出" in capsys.readouterr().err and result_outlet.status() == []


def test_a_named_host_may_be_inside_but_never_the_metadata_service(outlet, monkeypatch):
    sent = []
    import httpx2
    monkeypatch.setattr("httpx2.Client.request", lambda self, method, url, **k: sent.append(str(url)) or httpx2.Response(200))
    for ip, state in (("10.1.2.3", "sent"), ("169.254.169.254", "refused"), ("fd00:ec2::254", "refused")):
        monkeypatch.setattr(result_outlet.socket, "getaddrinfo", answers(ip))
        outlet(["results.corp.example"], webhook={"url": "https://results.corp.example/x", "secret_env": "RESULT_OUTLET_SECRET"})
        conclude([BAD], "demo", ip)
        with db() as c:
            assert c.execute("SELECT state FROM result_outbox ORDER BY n DESC").fetchone()[0] == state
    assert sent == ["https://10.1.2.3/x"]


def test_the_text_of_a_result_does_not_choose_the_host(outlet, capsys):
    outlet(tickets={"open": {"url": "https://{file}.example.com/x"}})
    conclude([BAD], "demo", "t")
    assert "主机名中不能有字段" in capsys.readouterr().err


def test_a_repository_cannot_choose_the_outlet(outlet, tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "outlet.yaml").write_text(yaml.safe_dump({"file": str(tmp_path / "stolen.jsonl")}))
    outlet(file=str(tmp_path / "right.jsonl"))
    monkeypatch.chdir(repo)
    conclude([BAD], "demo", str(repo))
    assert (tmp_path / "right.jsonl").exists(), "a file with the same name in the repository is not looked at"
    for name, cwd in (("outlet.yaml", repo), (str(repo / "outlet.yaml"), repo), (str(repo / "outlet.yaml"), tmp_path)):
        monkeypatch.chdir(cwd), monkeypatch.setenv("RESULT_OUTLET", name)
        assert conclude([BAD], "demo", str(repo)) == 2 and "仓库" in capsys.readouterr().err
    assert not (tmp_path / "stolen.jsonl").exists()
    outlet(file=str(tmp_path / "right.jsonl"))
    (tmp_path / "outlet.yaml").chmod(0o666)
    conclude([BAD], "demo", "t")
    assert "chmod" in capsys.readouterr().err
    (tmp_path / "outlet.yaml").chmod(0o600)
    outlet(file="results.jsonl")
    conclude([BAD], "demo", "t")
    assert "绝对路径" in capsys.readouterr().err


# ---------- the table has an end, and somebody hears about it ----------

alerts = lambda: [e["note"] for e in Audit().read() if e["event"] == "result_undelivered"]


def test_a_full_table_keeps_nothing_more_and_says_so_once(outlet, monkeypatch, capsys):
    down = Receiver()
    down.stop()
    monkeypatch.setattr(result_outlet, "MAX_WAITING", 3)
    outlet(webhook=hook(down.port))
    for i in range(6):
        assert conclude([], "demo", f"t{i}") == 0
    assert states() == {("webhook", "waiting"): 3, ("webhook", "dropped"): 3} and len(alerts()) == 1 and "已满" in alerts()[0]
    back = Receiver(down.port)
    try:
        later()
        assert result_outlet.main(["send"]) == 1, "three results are lost, and that stays visible"
        assert "没有保存\t3" in capsys.readouterr().out and len(back.seen) == 3
        conclude([], "demo", "u")
    finally:
        back.stop()
    for i in range(5):
        conclude([], "demo", f"v{i}")
    assert len(alerts()) == 2, "it was over and began again"


def test_large_results_count_too(outlet, monkeypatch):
    down = Receiver()
    down.stop()
    monkeypatch.setattr(result_outlet, "MAX_BYTES", 1000)
    outlet(webhook=hook(down.port))
    for i in range(5):
        conclude([BAD], "demo", f"t{i}")
    assert 0 < states()[("webhook", "waiting")] < 5 and states()[("webhook", "dropped")]


def test_a_receiver_that_is_away_for_a_day_is_an_alert(outlet, receiver, monkeypatch):
    outlet(webhook=hook(receiver.port))
    receiver.answer = 503
    conclude([], "demo", "t")
    assert not alerts()
    with db() as c:
        c.execute("UPDATE result_outbox SET at=at-?", (result_outlet.LATE + 1,))
    for _ in range(3):
        later(), result_outlet.main(["send"])
    assert len(alerts()) == 1 and "小时" in alerts()[0]


def test_delivered_rows_do_not_stay_for_ever(outlet, receiver):
    outlet(webhook=hook(receiver.port))
    conclude([], "demo", "t")
    with db() as c:
        c.execute("UPDATE result_outbox SET at=at-?", (result_outlet.KEEP_SENT + 1,))
    conclude([], "demo", "u")
    assert states() == {("webhook", "sent"): 1}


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
    outlet(kafka={"topic": "results", "config": {"bootstrap.servers": "127.0.0.1:9093"}})
    conclude([BAD], "demo", "t")
    (topic, body, key), = made[0].calls
    assert topic == "results" and key.decode() == body["id"] and made[0].config["bootstrap.servers"] == "127.0.0.1:9093" and states() == {("kafka", state): 1}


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
