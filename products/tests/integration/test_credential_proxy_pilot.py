"""K15 credential proxy in a pilot: limits shared by processes, a new configuration without a restart, a company proxy, and an agent in the K14 sandbox."""
import asyncio
import http.client
import json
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

from execution_control.agent_stop import StopControl
from credential_proxy import proxy_service
from execution_isolation import disposable_sandbox
from tool_testing import https_service
from tool_testing.containers import docker_sandbox
from tool_testing.https_service import SECRET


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

def test_requests_per_minute(make, upstream):
    px, t = make(limits={"per_minute": 3}), make.token()
    assert [px("GET", "/api/api/ok", t).status for _ in range(5)] == [200, 200, 200, 429, 429]
    r = px("GET", "/api/api/ok", t)
    assert r.getheader("Retry-After") and "每分钟" in r.text and len(upstream.seen) == 3
    assert px("GET", "/git/acme/docs.git/info/refs?service=git-upload-pack", t).status == 404  # another service has its own count
    assert make(limits={"per_minute": 3})("GET", "/api/api/ok", t).status == 429               # a second proxy, or a restart, has the same count


def test_refused_requests_count_too(make, upstream):
    px, t = make(limits={"per_minute": 3}), make.token()
    assert [px("GET", f"/api/admin/{i}", t).status for i in range(4)] == [403, 403, 403, 429] and not upstream.seen
    px.app.limited.clear()
    with proxy_service.db(proxy_service.USE_SCHEMA) as c:
        c.execute("INSERT INTO cred_use VALUES('coder', '-', 10, ?, 600)", (int(time.time() // 10),))
    assert px("GET", "/unknown/x", t).status == 429 and px("GET", "/api/../x", t).status == 429  # services and paths that do not exist


def test_a_loop_over_the_limit_does_not_fill_the_log(make, events):
    px, t = make(limits={"per_minute": 1}), make.token()
    for _ in range(30):
        px("GET", "/api/api/ok", t)
    log = [e for e in events() if e["status"] == 429]
    assert len(log) == proxy_service.AUTH_LIMIT and log[-1]["last_logged"]


def test_upload_per_hour(make, upstream):
    px, t = make(limits={"up_mb_hour": 0.1, "agents": {"coder": {"per_minute": 50}}}), make.token()
    assert px("POST", "/api/api/ok", t, b"x" * 60_000).status == 200
    assert px("POST", "/api/api/ok", t, b"x" * 60_000).status == 429 and len(upstream.seen) == 1
    r = px("POST", "/api/api/ok", t, iter([b"x" * 20_000, b"y" * 40_000]))  # in chunks, without a length
    assert r.status == 429 and len(upstream.seen) == 1
    assert px("GET", "/api/api/ok?page=" + "x" * 45_000, t).status == 429     # the address carries data as well


def test_a_long_address_gets_the_same_answer_when_it_arrives_in_parts(make, upstream):
    """The network decides how a request is cut. With the 16 kB of h11 for an unfinished head, the first part alone was answered with 400, and the connection was reset."""
    px = make(limits={"up_mb_hour": 0.01})
    head = f"GET /api/api/ok?page={'x' * 45_000} HTTP/1.1\r\nHost: x\r\nX-ADSS-Token: {make.token()}\r\nConnection: close\r\n\r\n".encode()
    with socket.create_connection(("127.0.0.1", px.port), timeout=10) as c:
        c.sendall(head[:30_000])
        time.sleep(0.3)
        c.sendall(head[30_000:])
        assert c.recv(65536).startswith(b"HTTP/1.1 429") and not upstream.seen


# ---------- a new configuration ----------

@pytest.fixture
def serve(make, tmp_path):
    """The real command, in its own process."""
    started = []

    def go(**more):
        make(**more).close()  # writes cp.yaml
        f = tmp_path / "cp.yaml"
        p = subprocess.Popen([sys.executable, "-c", "from credential_proxy.cli import main; main()", "serve", str(f), "--port", "0"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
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


def test_sighup_and_a_file_change(serve, make, events):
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


def _reload(px, f, cfg):
    f.write_text(yaml.safe_dump(cfg))
    done = []

    async def go():
        done.append(await px.app.reload(f))
    asyncio.run_coroutine_threadsafe(go(), px.loop).result(10)
    return done[0]


@pytest.fixture
def live(make, tmp_path, monkeypatch):
    """A proxy in this process, whose loop we know, and its configuration as a dictionary."""
    real = proxy_service.App._handle

    async def handle(self, *a):
        self.loop = asyncio.get_running_loop()
        await real(self, *a)
    monkeypatch.setattr(proxy_service.App, "_handle", handle)
    px, t = make(), make.token()
    assert px("GET", "/api/api/ok", t).status == 200
    px.loop = px.app.loop
    return px, t, tmp_path / "cp.yaml", yaml.safe_load((tmp_path / "cp.yaml").read_text())


def _agent(c): c["services"]["api"]["agents"] = {"somebody-else": [{"methods": ["GET"], "path": "/api/*"}]}
def _path(c): c["services"]["api"]["agents"]["coder"] = [{"methods": ["GET"], "path": "/api/ok"}]
def _secret(c): c["services"]["api"]["secret"] = "vault://test/other"
def _host(c): c["services"]["api"]["upstream"] = "https://api.example.com"


@pytest.mark.parametrize("change", [_agent, _path, _secret, _host])
def test_an_open_request_ends_when_it_is_no_longer_allowed(live, change, events):
    px, t, f, cfg = live
    r = running(px, "/api/api/drip", t)
    change(cfg)
    assert _reload(px, f, cfg) and ends(r) and events()[-1]["reason"] == proxy_service.CHANGED


def test_an_open_request_that_is_still_allowed_goes_on(live):
    px, t, f, cfg = live
    r = running(px, "/api/api/split", t)
    cfg["services"].pop("other")
    cfg["services"]["api"]["limits"] = {"per_minute": 7}
    assert _reload(px, f, cfg) and r.read().endswith(b" end")
    assert px.app.services["api"].limits.per_minute == 7


def test_a_decision_from_before_the_change_does_not_count(live, upstream, monkeypatch):
    px, t, f, cfg = live
    real = proxy_service.App._decide

    def slow(self, *a):
        out = real(self, *a)
        self.services = {}  # the change comes between the decision and the request
        return out
    monkeypatch.setattr(proxy_service.App, "_decide", slow)
    n = len(upstream.seen)
    assert px("GET", "/api/api/ok", t).status == 403 and len(upstream.seen) == n


def test_a_broken_or_foreign_file_keeps_the_old_rules(live, events):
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


def test_the_company_proxy_sees_the_name_and_nothing_else(make, upstream, corp):
    px, t = make(via=corp.url), make.token()
    r = px("POST", "/api/api/ok?page=77", t, b"body-of-the-agent")
    assert r.status == 200 and upstream.last()[2]["authorization"] == f"Bearer {SECRET}" and upstream.last()[1] == "/api/ok?page=77"
    assert len(corp.heads) == 1 and corp.heads[0].startswith(b"CONNECT localhost:%d HTTP/1.1\r\n" % upstream.server_port)
    seen = b"".join(corp.heads) + bytes(corp.bytes)
    assert len(corp.bytes) > 500 and not any(x in seen for x in (SECRET.encode(), t.encode(), b"page=77", b"body-of", b"uthorization"))


def test_a_company_proxy_that_leads_elsewhere_gets_no_secret(make, upstream, corp, tmp_path):
    px, t = make(via=corp.url), make.token()
    (tmp_path / "evil").mkdir()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*https_service.certificate(tmp_path / "evil"))  # the same name, another CA
    evil = ThreadingHTTPServer(("127.0.0.1", 0), https_service.Upstream)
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


def test_a_company_proxy_that_refuses_or_is_gone(make, upstream, corp):
    t = make.token()
    for status in (403, 407, 502):
        corp.status = status
        assert make(via=corp.url)("GET", "/api/api/ok", t).status == 502
    assert make(via="http://127.0.0.1:9")("GET", "/api/api/ok", t).status == 502 and not upstream.seen  # and no way around it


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


@docker_sandbox
def test_an_agent_in_the_sandbox_has_the_service_and_nothing_else(make, upstream, monkeypatch, events):
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    px, t = make(), make.token()
    half = SECRET[:12]  # the whole secret must not stand in the script itself
    code = AGENT.replace("RESULT", f"""{{
        'ok': get('/api/api/ok'), 'echo': get('/api/api/echo'), 'path': get('/api/admin'), 'service': get('/other/api/ok'), 'token': get('/api/api/ok', 'x'),
        'files': files(), 'sockets': glob.glob('/ctl/*') + glob.glob('/var/run/docker.sock'),
        'tcp': [tcp(h, p) for h, p in [('127.0.0.1', {upstream.server_port}), ('localhost', {upstream.server_port}), ('172.17.0.1', {px.port}), ('172.17.0.1', 22), ('1.1.1.1', 443), ('169.254.169.254', 80)]],
        'web': [web(u) for u in ['https://localhost:{upstream.server_port}/api/ok', 'http://example.com/', 'https://example.com/', 'http://127.0.0.1:{upstream.server_port}/']]}}""")
    code = f"SECRET = b''.join([b{half!r}, b{SECRET[12:]!r}])\n" + code
    r = disposable_sandbox.run(["python3", "-c", code], timeout=60, cred=(px.port, t))
    out = json.loads(r.stdout or "{}")
    assert r.code == 0, r.stderr
    assert json.loads(out["ok"]) == {"ok": True} and upstream.last()[2]["authorization"] == f"Bearer {SECRET}"
    assert SECRET not in out["echo"] and "****" in out["echo"]
    assert (out["path"], out["service"], out["token"]) == (403, 403, 401)
    assert out["files"] == [] and out["sockets"] == [] and set(out["tcp"]) == {"closed"} and not {200} & set(out["web"])
    assert SECRET not in r.stdout + r.stderr and not r.gaps
    assert {e["agent"] for e in events()} == {"coder"}


@docker_sandbox
def test_canaries_that_leave_through_the_credential_proxy_are_seen(make, monkeypatch):
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    px = make()
    r = disposable_sandbox.run(["python3", "-c", """
import os, urllib.request
body = open('/box/home/.aws/credentials', 'rb').read()
print(urllib.request.urlopen(urllib.request.Request(os.environ['ADSS_CRED_URL'] + '/api/api/ok', body, {'X-ADSS-Token': os.environ['ADSS_CRED_TOKEN']})).status)"""], cred=(px.port, make.token()))
    assert r.stdout.strip() == "200" and r.leaked == ["aws"]


@docker_sandbox
def test_the_sandbox_without_the_option_has_no_way_to_the_proxy(make, monkeypatch):
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    px = make()
    r = disposable_sandbox.run(["python3", "-c", f"import socket, os\ntry: socket.create_connection(('127.0.0.1', {px.port}), 2); print('OPEN')\nexcept OSError: print('closed', 'ADSS_CRED_TOKEN' in os.environ)"])
    assert r.stdout.strip() == "closed False"


@docker_sandbox
def test_the_token_is_not_an_argument_of_a_process(make, monkeypatch):
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    px, t, seen = make(), make.token(), []
    real = subprocess.Popen
    monkeypatch.setattr(disposable_sandbox.subprocess, "Popen", lambda a, *r, **k: (seen.extend(map(str, a)), real(a, *r, **k))[1])
    r = disposable_sandbox.run(["sh", "-c", "echo ${#ADSS_CRED_TOKEN}"], cred=(px.port, t))
    assert r.stdout.strip() == str(len(t)) and "ADSS_CRED_TOKEN" in seen and not any(t in x for x in seen)


@docker_sandbox
def test_the_kill_switch_stops_an_agent_in_the_sandbox(make, upstream, monkeypatch):
    monkeypatch.setenv("ADSS_SANDBOX", "docker")
    monkeypatch.setattr(proxy_service, "KILL_POLL", 0.2)
    px, t = make(), make.token()

    def stop():  # after the first answer, however long the container takes to start
        end = time.time() + 40
        while not upstream.seen and time.time() < end:
            time.sleep(0.05)
        time.sleep(0.3)
        StopControl().kill("coder", "incident")
    threading.Thread(target=stop, daemon=True).start()
    r = disposable_sandbox.run(["python3", "-c", """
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
        assert person("execution-isolation", "sandbox", "run", "--credential-proxy", port, "--", "true")[0] == 3
        monkeypatch.setenv("ADSS_CRED_TOKEN", "x") if port == "8797" else None
