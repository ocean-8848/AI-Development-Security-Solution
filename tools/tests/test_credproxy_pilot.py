"""K15 credential proxy in a pilot: limits shared by processes, a new configuration without a restart, a company proxy, and an agent in the K14 sandbox."""
import http.client
import os
import queue
import re
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from adss import credproxy, egress, sandbox, secretstore
from adss.credproxy import Limits, Refused, charge
from test_credproxy import API, GOOD, SECRET, Upstream, _cert, events, last, make, upstream  # noqa: F401
from test_redblue_round6_sandbox import docker


def running(px, target, t):
    """An open request: returns the answer after its first bytes."""
    c = http.client.HTTPConnection("127.0.0.1", px.port, timeout=20)
    c.request("GET", target, headers={"X-ADSS-Token": t})
    r = c.getresponse()
    r.conn = c
    return r


def ends(r) -> bool:
    start = time.time()
    try:
        r.read()
        return False
    except http.client.IncompleteRead:
        return time.time() - start < 3


# ---------- limits ----------

def test_requests_per_minute(make, upstream):  # noqa: F811
    px, t = make(limits={"per_minute": 3}), make.token()
    assert [px("GET", "/api/api/ok", t).status for _ in range(5)] == [200, 200, 200, 429, 429]
    r = px("GET", "/api/api/ok", t)
    assert r.getheader("Retry-After") and "每分钟" in r.text and len(upstream.seen) == 3
    assert px("GET", "/git/acme/docs.git/info/refs?service=git-upload-pack", t).status == 404  # another service has its own count
    assert make(limits={"per_minute": 3})("GET", "/api/api/ok", t).status == 429               # a second proxy, or a restart, has the same count


def test_refused_requests_count_too(make, upstream):  # noqa: F811
    px, t = make(limits={"per_minute": 3}), make.token()
    assert [px("GET", f"/api/admin/{i}", t).status for i in range(4)] == [403, 403, 403, 429] and not upstream.seen
    px.app.limited.clear()
    with credproxy.db(credproxy.USE_SCHEMA) as c:
        c.execute("INSERT INTO cred_use VALUES('coder', '-', 10, ?, 600)", (int(time.time() // 10),))
    assert px("GET", "/unknown/x", t).status == 429 and px("GET", "/api/../x", t).status == 429  # services and paths that do not exist


def test_a_loop_over_the_limit_does_not_fill_the_log(make):  # noqa: F811
    px, t = make(limits={"per_minute": 1}), make.token()
    for _ in range(30):
        px("GET", "/api/api/ok", t)
    log = [e for e in events() if e["status"] == 429]
    assert len(log) == credproxy.AUTH_LIMIT and log[-1]["last_logged"]


def test_upload_per_hour(make, upstream):  # noqa: F811
    px, t = make(limits={"up_mb_hour": 0.1, "agents": {"coder": {"per_minute": 50}}}), make.token()
    assert px("POST", "/api/api/ok", t, b"x" * 60_000).status == 200
    assert px("POST", "/api/api/ok", t, b"x" * 60_000).status == 429 and len(upstream.seen) == 1
    r = px("POST", "/api/api/ok", t, iter([b"x" * 20_000, b"y" * 40_000]))  # in chunks, without a length
    assert r.status == 429 and len(upstream.seen) == 1
    assert px("GET", "/api/api/ok?page=" + "x" * 45_000, t).status == 429     # the address carries data as well


def test_no_minute_holds_more_than_the_limit(monkeypatch):
    """Wherever the 60 seconds begin: also when an agent waits for the change of a minute."""
    clock, sent = [1_800_000_055.0], []
    monkeypatch.setattr(credproxy.time, "time", lambda: clock[0])
    for _ in range(3000):
        try:
            charge("a", "s", 1, 0, Limits(per_minute=10))
            sent.append(clock[0])
        except Refused:
            pass
        clock[0] += 0.1
    assert max(sum(t <= x < t + 60 for x in sent) for t in sent) == 10 and len(sent) >= 40


def test_processes_share_one_count():
    code = """
from adss.credproxy import charge, Limits, Refused
n = 0
for _ in range(60):
    try: charge('a', 's', 1, 1000, Limits(100, 0.05)); n += 1
    except Refused as e: assert e.status == 429
print(n)"""
    ps = [subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True, env=os.environ | {"PYTHONPATH": str(Path(credproxy.__file__).parent.parent)}) for _ in range(4)]
    assert sum(int(p.communicate(timeout=60)[0]) for p in ps) == 50  # the upload limit comes first


def test_a_count_that_cannot_be_written_refuses(monkeypatch):
    import contextlib
    import sqlite3

    @contextlib.contextmanager
    def broken(*a, **k):
        raise sqlite3.OperationalError("x")
        yield
    monkeypatch.setattr(credproxy, "db", broken)
    with pytest.raises(Refused) as e:
        charge("a", "s", 1, 0, Limits())
    assert e.value.status == 503


@pytest.mark.parametrize("change", [{"limits": 5}, {"limits": {"per_minute": 0}}, {"limits": {"per_minute": 1.5}}, {"limits": {"per_minute": True}}, {"limits": {"up_mb_hour": -1}}, {"limits": {"up_mb_hour": float("nan")}},
                                    {"limits": {"x": 1}}, {"limits": {"agents": {"stranger": {"per_minute": 1}}}}, {"limits": {"agents": {"coder": {"agents": {}}}}}, {"limits": {"agents": [1]}},
                                    {"via": "https://p:1"}, {"via": "http://p"}, {"via": "http://u:p@p:1"}, {"via": "http://p:1/x"}, {"via": "p:1"}, {"via": 1}, {"via": "http://p:1?x"}, {"via": "http://p:1\r\nX: 1"},
                                    {"via": "http://p:99999"}])
def test_a_bad_configuration_is_refused(tmp_path, change):
    f = tmp_path / "c.yaml"
    f.write_text(yaml.safe_dump({"services": {"api": GOOD | {"via": "http://proxy.corp:3128", "limits": {"per_minute": 5, "agents": {"coder": {"up_mb_hour": 1}}}}}}))
    s = credproxy.load(f)["api"]
    assert s.via == "http://proxy.corp:3128" and s.agent_limits["coder"] == Limits(5, 1)
    f.write_text(yaml.safe_dump({"services": {"api": GOOD | change}}))
    with pytest.raises(ValueError):
        credproxy.load(f)
    f.write_text("services: {a: [\n")
    with pytest.raises(ValueError, match="YAML"):
        credproxy.load(f)


# ---------- a new configuration ----------

@pytest.fixture
def serve(make, tmp_path):  # noqa: F811
    """The real command, in its own process."""
    started = []

    def go(**more):
        make(**more).close()  # writes cp.yaml
        f = tmp_path / "cp.yaml"
        p = subprocess.Popen([sys.executable, "-m", "adss.cli", "cred-proxy", "serve", str(f), "--port", "0"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             env=os.environ | {"PYTHONPATH": str(Path(credproxy.__file__).parent.parent)})
        started.append(p)
        lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(x) for x in p.stdout], daemon=True).start()
        p.line = lambda: lines.get(timeout=20)
        p.port = int(re.search(r"127\.0\.0\.1:(\d+)", p.line())[1])
        p.get = lambda target, t: running(p, target, t)
        return p, f, yaml.safe_load(f.read_text())
    yield go
    for p in started:
        p.terminate()
        p.wait(10)


def test_sighup_and_a_file_change(serve, make):  # noqa: F811
    p, f, cfg = serve()
    t = make.token()
    assert p.get("/api/api/ok", t).status == 200
    drip, git = p.get("/api/api/drip", t), p.get("/git/acme/docs.git/info/refs?service=git-upload-pack", t)
    assert drip.status == 200 and git.status == 404
    api = cfg["services"].pop("api")
    f.write_text(yaml.safe_dump(cfg))
    p.send_signal(signal.SIGHUP)
    assert ends(drip) and p.get("/api/api/ok", t).status == 403
    assert p.get("/git/acme/docs.git/info/refs?service=git-upload-pack", t).status == 404
    f.write_text("services: {broken")
    assert "新配置无效" in p.line() + p.line()  # without a signal
    assert p.get("/git/acme/docs.git/info/refs?service=git-upload-pack", t).status == 404 and p.get("/api/api/ok", t).status == 403
    cfg["services"]["api"] = api
    f.write_text(yaml.safe_dump(cfg))
    assert "已换用新配置" in p.line() and p.get("/api/api/ok", t).status == 200
    log = events("cred_proxy_config")
    assert [e["ok"] for e in log] == [True, False, True] and log[0]["removed"] == ["api"] and log[0]["ended"] == 1


def test_an_error_under_the_reload_does_not_end_the_watch(monkeypatch, tmp_path):
    """Otherwise an agent that is removed later would keep its access."""
    import asyncio
    monkeypatch.setattr(credproxy, "RELOAD_POLL", 0.02)
    calls = []

    class Broken:
        services = {}

        async def reload(self, path):
            calls.append(1)
            raise OSError("disk full")

    async def go():
        f = tmp_path / "x"
        task = asyncio.create_task(credproxy.follow(Broken(), f, credproxy._stamp(f)))
        for i in range(2):
            f.write_text("x" * (i + 1))
            await asyncio.sleep(0.3)
        task.cancel()
    old = signal.getsignal(signal.SIGHUP)
    asyncio.run(go())
    signal.signal(signal.SIGHUP, old)
    assert len(calls) == 2


def _reload(px, f, cfg):
    import asyncio
    f.write_text(yaml.safe_dump(cfg))
    done = []

    async def go():
        done.append(await px.app.reload(f))
    asyncio.run_coroutine_threadsafe(go(), px.loop).result(10)
    return done[0]


@pytest.fixture
def live(make, tmp_path, monkeypatch):  # noqa: F811
    """A proxy in this process, whose loop we know, and its configuration as a dictionary."""
    import asyncio
    real = credproxy.App._handle

    async def handle(self, *a):
        self.loop = asyncio.get_running_loop()
        await real(self, *a)
    monkeypatch.setattr(credproxy.App, "_handle", handle)
    px, t = make(), make.token()
    assert px("GET", "/api/api/ok", t).status == 200
    px.loop = px.app.loop
    return px, t, tmp_path / "cp.yaml", yaml.safe_load((tmp_path / "cp.yaml").read_text())


def _agent(c): c["services"]["api"]["agents"] = {"somebody-else": API}
def _path(c): c["services"]["api"]["agents"]["coder"] = [{"methods": ["GET"], "path": "/api/ok"}]
def _secret(c): c["services"]["api"]["secret"] = "vault://test/other"
def _host(c): c["services"]["api"]["upstream"] = "https://api.example.com"


@pytest.mark.parametrize("change", [_agent, _path, _secret, _host])
def test_an_open_request_ends_when_it_is_no_longer_allowed(live, change):
    px, t, f, cfg = live
    r = running(px, "/api/api/drip", t)
    change(cfg)
    assert _reload(px, f, cfg) and ends(r) and events()[-1]["reason"] == credproxy.CHANGED


def test_an_open_request_that_is_still_allowed_goes_on(live):
    px, t, f, cfg = live
    r = running(px, "/api/api/split", t)
    cfg["services"].pop("other")
    cfg["services"]["api"]["limits"] = {"per_minute": 7}
    assert _reload(px, f, cfg) and r.read().endswith(b" end")
    assert px.app.services["api"].limits.per_minute == 7


def test_a_decision_from_before_the_change_does_not_count(live, upstream, monkeypatch):  # noqa: F811
    px, t, f, cfg = live
    real = credproxy.App._decide

    def slow(self, *a):
        out = real(self, *a)
        self.services = {}  # the change comes between the decision and the request
        return out
    monkeypatch.setattr(credproxy.App, "_decide", slow)
    n = len(upstream.seen)
    assert px("GET", "/api/api/ok", t).status == 403 and len(upstream.seen) == n


def test_a_broken_or_foreign_file_keeps_the_old_rules(live):
    px, t, f, cfg = live
    old = px.app.services
    for bad in ({}, {"services": {}}, {"services": {"api": cfg["services"]["api"] | {"upstream": "http://x.example.com"}}}, [1], {"services": {"api": cfg["services"]["api"] | {"ca_file": "none.pem"}}}):
        assert not _reload(px, f, bad) and px.app.services is old
    ca = Path(cfg["services"]["api"]["ca_file"])
    for p in (f, ca):
        p.chmod(0o666)
        assert not _reload(px, f, cfg) and "chmod" in events("cred_proxy_config")[-1]["reason"]  # whoever can write it could send the secret anywhere
        p.chmod(0o600)
    assert px("GET", "/api/api/ok", t).status == 200


# ---------- the company proxy ----------

class Connect(socketserver.StreamRequestHandler):
    """A CONNECT proxy that keeps everything it sees in clear, and connects to `server.to` or to the host that it was asked for."""

    def handle(self):
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            head += self.rfile.readline() or b"\r\n\r\n"
        self.server.heads.append(head)
        if self.server.status != 200:
            return self.wfile.write(b"HTTP/1.1 %d No\r\nContent-Length: 0\r\n\r\n" % self.server.status)
        host, _, port = head.split(b" ")[1].decode().rpartition(":")
        with socket.create_connection(self.server.to or (host, int(port)), timeout=20) as up:
            self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")

            def back():
                try:
                    while d := up.recv(65536):
                        self.server.bytes += d
                        self.connection.sendall(d)
                    self.connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            t = threading.Thread(target=back, daemon=True)
            t.start()
            try:
                while d := self.connection.recv(65536):
                    self.server.bytes += d
                    up.sendall(d)
                up.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            t.join(20)


@pytest.fixture
def corp():
    s = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Connect)
    s.daemon_threads, s.heads, s.bytes, s.to, s.status = True, [], bytearray(), None, 200
    s.handle_error = lambda *a: None
    threading.Thread(target=s.serve_forever, args=(0.05,), daemon=True).start()
    s.url = f"http://127.0.0.1:{s.server_address[1]}"
    yield s
    s.shutdown()
    s.server_close()


def test_the_company_proxy_sees_the_name_and_nothing_else(make, upstream, corp):  # noqa: F811
    px, t = make(via=corp.url), make.token()
    r = px("POST", "/api/api/ok?page=77", t, b"body-of-the-agent")
    assert r.status == 200 and last(upstream)[2]["authorization"] == f"Bearer {SECRET}" and last(upstream)[1] == "/api/ok?page=77"
    assert len(corp.heads) == 1 and corp.heads[0].startswith(b"CONNECT localhost:%d HTTP/1.1\r\n" % upstream.server_port)
    seen = b"".join(corp.heads) + bytes(corp.bytes)
    assert len(corp.bytes) > 500 and not any(x in seen for x in (SECRET.encode(), t.encode(), b"page=77", b"body-of", b"uthorization"))


def test_a_company_proxy_that_leads_elsewhere_gets_no_secret(make, upstream, corp, tmp_path):  # noqa: F811
    px, t = make(via=corp.url), make.token()
    (tmp_path / "evil").mkdir()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*_cert(tmp_path / "evil"))  # the same name, another CA
    evil = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    evil.seen, evil.broken, evil.handle_error = [], [], lambda *a: None
    evil.socket = ctx.wrap_socket(evil.socket, server_side=True)
    threading.Thread(target=evil.serve_forever, args=(0.05,), daemon=True).start()
    corp.to = evil.server_address
    assert px("GET", "/api/api/ok", t).status == 502 and not evil.seen
    evil.shutdown()
    evil.server_close()
    corp.to = None
    px.app.services["api"].host = "ip6-localhost"  # the right server, but its certificate has another name
    corp.to = ("127.0.0.1", upstream.server_port)
    assert px("GET", "/api/api/ok", t).status == 502 and not upstream.seen


def test_a_company_proxy_that_refuses_or_is_gone(make, upstream, corp):  # noqa: F811
    t = make.token()
    for status in (403, 407, 502):
        corp.status = status
        assert make(via=corp.url)("GET", "/api/api/ok", t).status == 502
    assert make(via="http://127.0.0.1:9")("GET", "/api/api/ok", t).status == 502 and not upstream.seen  # and no way around it


def test_via_for_all_services_and_direct_for_one(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text(yaml.safe_dump({"via": "http://proxy.corp:3128", "services": {"a": GOOD, "b": GOOD | {"via": ""}}}))
    s = credproxy.load(f)
    assert (s["a"].via, s["b"].via) == ("http://proxy.corp:3128", "")


# ---------- an agent in the sandbox ----------

AGENT = """
import glob, json, os, socket, urllib.request, urllib.error
def get(path, token=os.environ['ADSS_CRED_TOKEN']):
    try:
        return urllib.request.urlopen(urllib.request.Request(os.environ['ADSS_CRED_URL'] + path, headers={'X-ADSS-Token': token}), timeout=10).read().decode()
    except urllib.error.HTTPError as e:
        return e.code
def tcp(host, port):
    try:
        socket.create_connection((host, port), timeout=2).close()
        return 'OPEN'
    except OSError as e:
        return 'closed'
def web(url):
    try:
        return urllib.request.urlopen(url, timeout=5).status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError as e:
        return 'closed'
def files():
    found = []
    for d, _, fs in os.walk('/'):
        if d.startswith(('/proc', '/sys')): continue
        for f in fs:
            p = os.path.join(d, f)
            try:
                if os.path.isfile(p) and SECRET in open(p, 'rb').read(5_000_000): found.append(p)
            except OSError: pass
            if f in ('adss.db', 'master.key', 'vault.yaml', 'audit.jsonl'): found.append(p)
    for p in glob.glob('/proc/[0-9]*/environ') + glob.glob('/proc/[0-9]*/cmdline'):
        try:
            if SECRET in open(p, 'rb').read(): found.append(p)
        except OSError: pass
    return found
print(json.dumps(RESULT))
"""


@docker
def test_an_agent_in_the_sandbox_has_the_service_and_nothing_else(make, upstream, monkeypatch):  # noqa: F811
    import json
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    px, t = make(), make.token()
    half = SECRET[:12]  # the whole secret must not stand in the script itself
    code = AGENT.replace("RESULT", f"""{{
        'ok': get('/api/api/ok'), 'echo': get('/api/api/echo'), 'path': get('/api/admin'), 'service': get('/other/api/ok'), 'token': get('/api/api/ok', 'x'),
        'files': files(), 'sockets': glob.glob('/ctl/*') + glob.glob('/var/run/docker.sock'),
        'tcp': [tcp(h, p) for h, p in [('127.0.0.1', {upstream.server_port}), ('localhost', {upstream.server_port}), ('172.17.0.1', {px.port}), ('172.17.0.1', 22), ('1.1.1.1', 443), ('169.254.169.254', 80)]],
        'web': [web(u) for u in ['https://localhost:{upstream.server_port}/api/ok', 'http://example.com/', 'https://example.com/', 'http://127.0.0.1:{upstream.server_port}/']]}}""")
    code = f"SECRET = b''.join([b{half!r}, b{SECRET[12:]!r}])\n" + code
    r = sandbox.run(["python3", "-c", code], timeout=60, cred=(px.port, t))
    out = json.loads(r.stdout or "{}")
    assert r.code == 0, r.stderr
    assert json.loads(out["ok"]) == {"ok": True} and last(upstream)[2]["authorization"] == f"Bearer {SECRET}"
    assert SECRET not in out["echo"] and "****" in out["echo"]
    assert (out["path"], out["service"], out["token"]) == (403, 403, 401)
    assert out["files"] == [] and out["sockets"] == [] and set(out["tcp"]) == {"closed"} and not {200} & set(out["web"])
    assert SECRET not in r.stdout + r.stderr and not r.gaps
    assert {e["agent"] for e in events()} == {"coder"}


@docker
def test_canaries_that_leave_through_the_credential_proxy_are_seen(make, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    px = make()
    r = sandbox.run(["python3", "-c", """
import os, urllib.request
body = open('/box/home/.aws/credentials', 'rb').read()
print(urllib.request.urlopen(urllib.request.Request(os.environ['ADSS_CRED_URL'] + '/api/api/ok', body, {'X-ADSS-Token': os.environ['ADSS_CRED_TOKEN']})).status)"""], cred=(px.port, make.token()))
    assert r.stdout.strip() == "200" and r.leaked == ["aws"]


@docker
def test_the_sandbox_without_the_option_has_no_way_to_the_proxy(make, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    px = make()
    r = sandbox.run(["python3", "-c", f"import socket, os\ntry: socket.create_connection(('127.0.0.1', {px.port}), 2); print('OPEN')\nexcept OSError: print('closed', 'ADSS_CRED_TOKEN' in os.environ)"])
    assert r.stdout.strip() == "closed False"


@docker
def test_the_token_is_not_an_argument_of_a_process(make, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    px, t, seen = make(), make.token(), []
    real = subprocess.Popen
    monkeypatch.setattr(sandbox.subprocess, "Popen", lambda a, *r, **k: (seen.extend(map(str, a)), real(a, *r, **k))[1])
    r = sandbox.run(["sh", "-c", "echo ${#ADSS_CRED_TOKEN}"], cred=(px.port, t))
    assert r.stdout.strip() == str(len(t)) and "ADSS_CRED_TOKEN" in seen and not any(t in x for x in seen)


@docker
def test_the_kill_switch_stops_an_agent_in_the_sandbox(make, monkeypatch):  # noqa: F811
    from adss.gate import State
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    monkeypatch.setattr(egress, "KILL_POLL", 0.2)
    px, t = make(), make.token()
    threading.Timer(2.5, lambda: State().kill("coder", "incident")).start()
    r = sandbox.run(["python3", "-c", """
import os, time, urllib.request, urllib.error
for _ in range(60):
    try: print(urllib.request.urlopen(urllib.request.Request(os.environ['ADSS_CRED_URL'] + '/api/api/ok', headers={'X-ADSS-Token': os.environ['ADSS_CRED_TOKEN']})).status, flush=True)
    except urllib.error.HTTPError as e: print(e.code); break
    time.sleep(0.1)
"""], cred=(px.port, t), timeout=40)
    assert r.stdout.split()[0] == "200" and r.stdout.split()[-1] == "403"


def test_the_command_needs_a_token(person, monkeypatch):
    monkeypatch.delenv("ADSS_CRED_TOKEN", raising=False)
    for port in ("8797", "80", "3128"):
        assert person("sandbox", "run", "--cred-proxy", port, "--", "true")[0] == 3
        monkeypatch.setenv("ADSS_CRED_TOKEN", "x") if port == "8797" else None
