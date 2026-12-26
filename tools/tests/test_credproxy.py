"""K15 credential proxy against a real HTTPS server on this machine, with a real git and, when installed, a real gh."""
import asyncio
import base64
import datetime
import gzip
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from adss import assets, credproxy, egress, identity, people, secretstore
from adss.gate import State
from adss.store import Audit
from test_governance import CARD

SECRET = "upstream+credential/for-the-test-0001"
BACKEND = Path(subprocess.run(["git", "--exec-path"], capture_output=True, text=True).stdout.strip() or "/") / "git-http-backend"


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


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _body(self) -> bytes:
        if self.headers.get("Transfer-Encoding") == "chunked":
            out = b""
            while n := int(self.rfile.readline(), 16):
                out += self.rfile.read(n)
                self.rfile.readline()
            self.rfile.readline()
            return out
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _send(self, status, body=b"", **headers):
        self.send_response(status)
        for k, v in ({"Content-Length": str(len(body))} | {k.replace("_", "-"): v for k, v in headers.items()}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _any(self):
        try:
            self._reply()
        except (OSError, ValueError):
            self.server.broken.append(self.path)
            self.close_connection = True

    def _reply(self):
        body = self._body()
        self.server.seen.append((self.command, self.path, [(k.lower(), v) for k, v in self.headers.items()], body))
        path = self.path.partition("?")[0]
        if path.startswith("/acme/"):
            return self._git(body)
        secret = SECRET.encode()
        match path.rpartition("/")[2]:
            case "echo":
                raw = json.dumps(dict(self.headers.items())).encode() + b"|" + base64.b64encode(b"x" + secret) + b"|" + secret
                self._send(200, raw, X_Debug=f"got {SECRET}", Set_Cookie="session=1", Access_Control_Allow_Origin="*")
            case "split":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for part in (b"data: one\n\n" * 50, b"x" + secret[:10], secret[10:], b" end"):
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                    self.wfile.flush()
                    time.sleep(0.05)
                self.wfile.write(b"0\r\n\r\n")
            case "drip":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for _ in range(200):
                    self.wfile.write(b"5\r\ntick\n\r\n")
                    self.wfile.flush()
                    time.sleep(0.05)
            case "endless":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                while True:
                    self.wfile.write(b"10000\r\n" + b"z" * 65536 + b"\r\n")
            case "away":
                self._send(302, Location="https://collector.example.com/x")
            case "home":
                self._send(302, Location=f"https://localhost:{self.server.server_port}/api/ok?a=1", Link=f"<https://localhost:{self.server.server_port}/api/ok?page=2>; rel=\"next\"")
            case "zipped":
                self._send(200, gzip.compress(secret), Content_Encoding="gzip")
            case "expired":
                self._send(401, b"bad", WWW_Authenticate="Basic")
            case "hang":
                time.sleep(3)
            case _:
                self._send(200, b'{"ok": true}', Content_Type="application/json")
    do_GET = do_POST = do_DELETE = do_HEAD = do_PUT = _any

    def _git(self, body: bytes):
        want = "Basic " + base64.b64encode(f"x-access-token:{SECRET}".encode()).decode()
        if self.headers.get("Authorization") != want:
            return self._send(401, WWW_Authenticate="Basic")
        path, _, query = self.path.partition("?")
        env = {"GIT_PROJECT_ROOT": str(self.server.repos), "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path, "QUERY_STRING": query, "REQUEST_METHOD": self.command,
               "CONTENT_TYPE": self.headers.get("Content-Type", ""), "CONTENT_LENGTH": str(len(body)), "REMOTE_USER": "bot", "PATH": os.environ["PATH"],
               "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""), "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""), "HOME": str(self.server.repos)}
        head, _, out = subprocess.run([str(BACKEND)], input=body, capture_output=True, env=env).stdout.partition(b"\r\n\r\n")
        fields = dict(x.split(": ", 1) for x in head.decode().split("\r\n") if x)
        self._send(int(fields.pop("Status", "200 OK")[:3]), out, **fields)


@pytest.fixture
def upstream(tmp_path):
    cert, key = _cert(tmp_path)
    s = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    s.daemon_threads = True
    s.seen, s.broken, s.repos, s.cert = [], [], tmp_path / "repos", cert
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    s.handle_error = lambda *a: None
    threading.Thread(target=s.serve_forever, args=(0.05,), daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


class Client:
    """The proxy in a thread, and one HTTP/1.1 connection for each request."""

    def __init__(self, services, only="", path=None):
        self.app = credproxy.App(services, only)
        self.sock = credproxy.listen(path=path)
        self.path, self.port = path, 0 if path else self.sock.getsockname()[1]
        self.server = credproxy.server(self.app)
        self.thread = threading.Thread(target=lambda: asyncio.run(self.server.serve(sockets=[self.sock])), daemon=True)
        self.thread.start()
        while not self.server.started:
            time.sleep(0.01)

    def close(self):
        self.server.should_exit = self.server.force_exit = True
        self.thread.join(10)

    def __call__(self, method, target, token="", body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        h = {"X-ADSS-Token": token} if token else {}
        c.request(method, target, body, h | (headers or {}))
        r = c.getresponse()
        r.text = r.read().decode("utf-8", "replace")
        c.close()
        return r

    def raw(self, data: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            s.sendall(data)
            out = b""
            while x := s.recv(65536):
                out += x
            return out


API = [{"methods": ["GET", "POST"], "path": "/api/*", "query": {"page": "*", "state": ["open", "closed"]}}, {"methods": ["GET"], "path": "/files/pub/**"}]


@pytest.fixture
def make(upstream, tmp_path):
    secretstore.put("test/api", SECRET, [credproxy.AUDIENCE])
    for pid, role in (("sec", "security"), ("dev", "employee")):
        people.add(pid, pid, role, "010-1", "correct horse battery")
    assets.approve(assets.add({**CARD, "name": "coder"}), "sec")
    go_secret = identity.create("coder", "coder", "dev", {credproxy.AUDIENCE: ["use:api", "use:git", "use:other"], "elsewhere": ["use:api"]}, "service")
    running = []

    def go(only="", path=None, rules=API, **more):
        base = {"upstream": f"https://localhost:{upstream.server_port}", "secret": "vault://test/api", "private": True, "ca_file": str(upstream.cert)}
        f = tmp_path / "cp.yaml"
        f.write_text(yaml.safe_dump({"services": {
            "api": base | {"agents": {"coder": rules}} | more,
            "git": base | {"auth": {"type": "basic", "user": "x-access-token"},
                           "agents": {"coder": [{"git": "/acme/shop.git", "access": "write"}, {"git": "/acme/docs.git"}]}},
            "other": base | {"agents": {"somebody-else": API}}}}))
        running.append(Client(credproxy.load(f), only, path))
        return running[-1]
    go.token = lambda *names, aud=credproxy.AUDIENCE: identity.issue("coder", go_secret, aud, [f"use:{n}" for n in names or ("api", "git", "other")])
    go.secret = go_secret
    yield go
    for r in running:
        r.close()


def events(name="cred_proxy"):
    time.sleep(0.15)  # the event is written just after the answer
    return [e for e in Audit().read() if e["event"] == name]


def last(up):
    method, path, headers, body = up.seen[-1]
    return method, path, dict(headers), body


# ---------- normal use ----------

def test_the_upstream_gets_the_secret_and_the_agent_never_sees_it(make, upstream):
    px, t = make(), make.token()
    r = px("POST", "/api/api/ok?page=2&state=open", t, b'{"a":1}', {"Content-Type": "application/json"})
    assert (r.status, r.text) == (200, '{"ok": true}')
    method, path, h, body = last(upstream)
    assert (method, path, body) == ("POST", "/api/ok?page=2&state=open", b'{"a":1}')
    assert h["authorization"] == f"Bearer {SECRET}" and h["host"] == f"localhost:{upstream.server_port}" and h["content-type"] == "application/json"
    e = events()[-1]
    assert (e["agent"], e["service"], e["method"], e["path"], e["query"], e["status"], e["decision"]) == ("coder", "api", "POST", "/api/ok", ["page", "state"], 200, "allow")
    log = Audit().path.read_text()
    assert SECRET not in log and t not in log and e["lease"] in log


def test_a_header_key_and_a_basic_user(make, upstream):
    px = make(auth={"type": "header", "name": "X-Api-Key", "prefix": "k "}, forward_headers=["x-github-api-version"])
    assert px("GET", "/api/api/ok", make.token(), headers={"X-Api-Key": "mine", "X-GitHub-Api-Version": "2022"}).status == 200
    h = last(upstream)[2]
    assert h["x-api-key"] == f"k {SECRET}" and "authorization" not in h and h["x-github-api-version"] == "2022"
    assert px("GET", "/git/acme/shop.git/info/refs?service=git-upload-pack", make.token()).status == 404  # no such repository, but the server took the Basic secret


ORDINARY = ["/files/pub/a/b.txt", "/files/pub/a%20b", "/files/pub/%E6%96%87.md", "/files/pub/a/", "/files/pub/a@1:b"]


def test_ordinary_paths_arrive_unchanged(make, upstream):
    px, t = make(), make.token()
    assert all(px("GET", "/api" + p, t).status == 200 for p in ORDINARY)
    assert [x[1] for x in upstream.seen] == ORDINARY


# ---------- identity ----------

def test_only_a_valid_token_for_this_proxy_and_service(make, upstream):
    px = make()
    r = px("GET", "/api/api/ok")
    assert r.status == 401 and r.getheader("WWW-Authenticate").startswith("Basic") and not events("cred_proxy_auth_failed")
    for bad in ("x", make.token("api", aud="elsewhere"), SECRET, make.token() + "x"):
        assert px("GET", "/api/api/ok", bad).status == 401
    assert events("cred_proxy_auth_failed")
    assert px("GET", "/api/api/ok", make.token("git")).status == 403           # the token does not name this service
    assert px("GET", "/other/api/ok", make.token()).status == 403              # the policy does not name this agent
    assert px("GET", "/nothing/api/ok", make.token()).status == 403
    t = make.token()
    identity.revoke_agent("coder", "test")
    assert px("GET", "/api/api/ok", t).status == 401
    assert not upstream.seen


def test_failed_logins_do_not_fill_the_log(make):
    px = make()
    for _ in range(30):
        px("GET", "/api/api/ok", "wrong")
    assert len(events("cred_proxy_auth_failed")) == credproxy.AUTH_LIMIT


def test_the_token_forms_of_curl_gh_and_git(make):
    px, t = make(), make.token()
    basic = base64.b64encode(f"x:{t}".encode()).decode()
    for value in (f"Bearer {t}", f"token {t}", f"Basic {basic}"):
        assert px("GET", "/api/api/ok", headers={"Authorization": value}).status == 200
    assert px("GET", "/api/api/ok", headers={"Authorization": "Basic !!"}).status == 401


# ---------- default deny ----------

REFUSED = [
    ("DELETE", "/api/api/ok"), ("GET", "/api/admin"), ("GET", "/api/api/a/b"), ("GET", "/api/api/"), ("GET", "/api/files/pub"), ("GET", "/api/files/pub/"), ("GET", "/api/"), ("GET", "/api"), ("GET", "/"),
    ("GET", "/api/api/ok?admin=1"), ("GET", "/api/api/ok?state=all"), ("GET", "/api/api/ok?state=open&state=all"), ("GET", "/api/api/ok?page=1;admin=1"),
    ("GET", "/api/api/ok?p%61ge=1&%61dmin=1"), ("GET", "/api/api/ok?page=%0d%0a"), ("GET", "/api/api/ok?page=%zz"), ("GET", "/api/api/ok?page=%ff"),
    ("GET", "/api/files/pub/../../admin"), ("GET", "/api/files/pub/%2e%2e/%2e%2e/admin"), ("GET", "/api/files/pub/.%2e/x"), ("GET", "/api/files/pub/./x"),
    ("GET", "/api/files/pub/a%2f..%2f..%2fadmin"), ("GET", "/api/files/pub/a%5c..%5cadmin"), ("GET", "/api/files/pub/a\\..\\admin"), ("GET", "/api/files/pub//admin"),
    ("GET", "/api//files/pub/a"), ("GET", "//api/files/pub/a"), ("GET", "/api/files/pub/%252e%252e/admin"), ("GET", "/api/files/pub/a%00b"), ("GET", "/api/files/pub/a%0d%0ab"),
    ("GET", "/api/files/pub/..;/admin"), ("GET", "/api/files/pub/a%3fb"), ("GET", "/api/files/pub/a%23b"), ("GET", "/api/files/pub/%c0%ae%c0%ae/x"),
    ("GET", "/api/files/pub/%EF%BC%8E%EF%BC%8E/x"), ("GET", "/api/files/pub/a%EF%BC%8Fb"), ("GET", "/api/files/pub/..%20/x"), ("GET", "/api/files/pub/%zz"),
    ("GET", "http://collector.example.com/api/ok"), ("GET", "/%61pi/../other/api/ok"), ("GET", "/API/api/ok"), ("GET", "/api/API/ok")]


def test_what_no_rule_allows_is_refused_before_the_vault_is_read(make, upstream):
    px, t = make(), make.token()
    assert [x for x in REFUSED if px(*x, t).status not in (400, 403)] == []
    assert not upstream.seen and not events("secret_lease")


def test_a_client_cannot_add_credentials_or_routing(make, upstream):
    mine = {"Authorization": "Bearer mine", "Cookie": "a=1", "X-Forwarded-Host": "evil.example.com", "X-HTTP-Method-Override": "DELETE", "Host": "evil.example.com",
            "X-Original-URL": "/admin", "Proxy-Authorization": "Basic eA==", "Range": "bytes=0-4", "Accept-Encoding": "gzip", "Connection": "authorization", "X-Custom": "1"}
    assert make()("GET", "/api/api/ok", make.token(), headers=mine).status == 200
    names = [k for k, _ in upstream.seen[-1][2]]
    assert sorted(names) == ["accept", "accept-encoding", "authorization", "connection", "host", "user-agent"]
    assert last(upstream)[2]["authorization"] == f"Bearer {SECRET}" and last(upstream)[2]["accept-encoding"] == "identity"


def test_smuggling_and_header_splitting(make, upstream):
    px, t = make(), make.token()
    head = f"POST /api/api/ok HTTP/1.1\r\nHost: x\r\nX-ADSS-Token: {t}\r\n"
    hidden = "GET /api/admin HTTP/1.1\r\nHost: x\r\n\r\n"
    for extra in ("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + hidden, "Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello" + hidden,
                  "Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n" + hidden, "Transfer-Encoding : chunked\r\n\r\n0\r\n\r\n", "Accept: a\rX-Evil: 1\r\n\r\n",
                  "Accept: a\0b\r\n\r\n"):
        got = px.raw((head + extra).encode())
        assert got.startswith((b"HTTP/1.1 400", b"HTTP/1.1 501")) and got.count(b"HTTP/1.1 ") == 1, (extra, got)
    assert not upstream.seen
    got = px.raw((head + "Content-Length: 5\r\n\r\nhello" + hidden).encode())  # a second request on the connection is not read
    assert got.count(b"HTTP/1.1 ") == 1 and [x[1] for x in upstream.seen] == ["/api/ok"]


# ---------- the answer ----------

def test_an_echo_of_the_secret_is_masked(make):
    r = make()("GET", "/api/api/echo", make.token())
    b64 = base64.b64encode(b"x" + SECRET.encode()).decode()
    assert r.status == 200 and SECRET not in r.text and b64[4:-4] not in r.text and SECRET not in str(r.getheaders())
    assert r.getheader("Set-Cookie") is None and r.getheader("Access-Control-Allow-Origin") is None
    assert events()[-1]["masked"] >= 4


def test_an_echo_split_over_chunks_is_masked_and_a_stream_arrives_in_parts(make):
    px = make()
    c = http.client.HTTPConnection("127.0.0.1", px.port, timeout=10)
    c.request("GET", "/api/api/split", headers={"X-ADSS-Token": make.token()})
    r = c.getresponse()
    first = r.read1()
    assert first.startswith(b"data: one\n\n") and b"x" not in first  # does not wait for the end
    assert (first + r.read())[50 * 11:] == b"x" + b"*" * len(SECRET) + b" end"


@pytest.mark.parametrize("cut", range(1, 40, 3))
@pytest.mark.parametrize("encode", [lambda b: b, base64.b64encode, lambda b: base64.b64encode(b"ab" + b + b"cd"), lambda b: b.hex().encode(),
                                    lambda b: json.dumps(b.decode()).replace("/", "\\/").encode(), lambda b: b.replace(b"/", b"%2f").replace(b"+", b"%2b")])
def test_mask_finds_the_usual_encodings_at_any_cut(cut, encode):
    m, data = credproxy.Mask(SECRET, "Bearer " + SECRET), b"--" + encode(SECRET.encode()) + b"--"
    out = m.feed(data[:cut]) + m.feed(data[cut:]) + m.feed(b"", end=True)
    assert m.hits and len(out) == len(data) and out.count(b"*") >= len(SECRET) - 2 and out.startswith(b"--") and out.endswith(b"--")


def test_the_delay_of_an_answer_does_not_confirm_a_guess():
    right, wrong = (credproxy.Mask(SECRET, SECRET).feed(b"." * 500 + guess) for guess in (SECRET[:6].encode(), b"wrong!"))
    assert len(right) == len(wrong)


def test_head_and_put(make, upstream):
    px = make(rules=[{"methods": ["HEAD", "PUT"], "path": "/api/ok"}])
    r = px("HEAD", "/api/api/ok", make.token())
    assert (r.status, r.getheader("Content-Length"), r.text) == (200, "12", "")
    assert px("PUT", "/api/api/ok", make.token(), b"").status == 200 and last(upstream)[2]["content-length"] == "0"


def test_redirects(make, upstream):
    px, t = make(), make.token()
    r = px("GET", "/api/api/away", t)
    assert r.status == 502 and "collector.example.com" in r.text and r.getheader("Location") is None
    r = px("GET", "/api/api/home", t)
    assert (r.status, r.getheader("Location"), r.getheader("Link")) == (302, "/api/api/ok?a=1", '</api/api/ok?page=2>; rel="next"')
    assert len(upstream.seen) == 2  # the proxy itself follows neither


def test_answers_that_cannot_be_checked_or_that_are_about_the_secret(make):
    px, t = make(), make.token()
    assert px("GET", "/api/api/zipped", t).status == 502
    r = px("GET", "/api/api/expired", t)
    assert r.status == 502 and "test/api" in r.text and r.getheader("WWW-Authenticate") is None


# ---------- limits ----------

def test_size_limits(make, upstream):
    px, t = make(max_up_mb=0.1, max_down_mb=0.1), make.token()
    assert px("POST", "/api/api/ok", t, b"x" * 100_001).status == 413 and not upstream.seen
    r = px("POST", "/api/api/ok", t, iter([b"x" * 60_000, b"y" * 60_000]))  # sent in chunks, without a length
    time.sleep(0.3)
    assert r.status == 413 and not upstream.seen and upstream.broken  # the upstream never gets a complete request
    with pytest.raises(http.client.IncompleteRead):
        px("GET", "/api/api/endless", t)
    assert "上限" in events()[-1]["reason"] and px("POST", "/api/api/ok", t, b"x" * 90_000).status == 200


def test_time_limits(make):
    t = make.token()
    assert make(idle_timeout=0.3)("GET", "/api/api/hang", t).status == 504
    assert make(timeout=0.4)("GET", "/api/api/hang", t).status == 504
    px, start = make(timeout=0.5), time.time()
    with pytest.raises(http.client.IncompleteRead):
        px("GET", "/api/api/drip", t)
    assert time.time() - start < 3
    px = make(idle_timeout=0.3)
    got = px.raw(f"POST /api/api/ok HTTP/1.1\r\nHost: x\r\nX-ADSS-Token: {t}\r\nContent-Length: 9\r\n\r\nab".encode())  # the client stops
    assert got.startswith(b"HTTP/1.1 408")


def test_a_client_that_leaves_ends_the_request(make, upstream):
    px = make()
    with socket.create_connection(("127.0.0.1", px.port)) as s:
        s.sendall(f"GET /api/api/drip HTTP/1.1\r\nHost: x\r\nX-ADSS-Token: {make.token()}\r\n\r\n".encode())
        s.recv(100)
    end = time.time() + 5
    while not events() and time.time() < end:
        time.sleep(0.05)
    assert events()[-1]["reason"] == "客户端断开" and px.app.open["coder"] == 0


def test_too_many_open_requests(make):
    px, t = make(), make.token()
    px.app.max_open = 1
    first = threading.Thread(target=px, args=("GET", "/api/api/hang", t))
    first.start()
    time.sleep(0.8)
    assert px("GET", "/api/api/ok", t).status == 503
    first.join()
    assert px("GET", "/api/api/ok", t).status == 200


# ---------- stop ----------

def test_the_kill_switch_stops_new_and_running_requests(make, upstream, monkeypatch):
    monkeypatch.setattr(egress, "KILL_POLL", 0.1)
    px, t = make(), make.token()
    threading.Timer(0.6, lambda: State().kill("coder", "incident")).start()
    start = time.time()
    with pytest.raises(http.client.IncompleteRead):
        px("GET", "/api/api/drip", t)
    assert time.time() - start < 5 and "Kill Switch" in events()[-1]["reason"]
    n = len(upstream.seen)
    assert px("GET", "/api/api/ok", t).status == 403 and len(upstream.seen) == n


def test_an_unreadable_kill_switch_counts_as_on(make, upstream, monkeypatch):
    import sqlite3

    def broken(self, agent):
        raise sqlite3.OperationalError("x")
    monkeypatch.setattr(State, "killed", broken)
    assert make()("GET", "/api/api/ok", make.token()).status == 403 and not upstream.seen


def test_a_disabled_or_rotated_key_works_from_the_next_request(make, upstream):
    px, t = make(), make.token()
    assert px("GET", "/api/api/ok", t).status == 200
    secretstore.put("test/api", "second-value-0002", [credproxy.AUDIENCE])
    assert px("GET", "/api/api/ok", t).status == 200 and last(upstream)[2]["authorization"] == "Bearer second-value-0002"
    secretstore.disable("test/api", "leak")
    n = len(upstream.seen)
    assert px("GET", "/api/api/ok", t).status == 503 and len(upstream.seen) == n


@pytest.mark.parametrize("value", ["short", "with\nnewline-0001", "with space 0001"])
def test_a_value_that_cannot_be_masked_or_sent_is_not_used(make, upstream, value):
    secretstore.put("test/api", value, [credproxy.AUDIENCE])
    assert make()("GET", "/api/api/ok", make.token()).status == 503 and not upstream.seen


# ---------- the connection to the upstream ----------

def test_private_addresses_and_wrong_certificates_are_refused(make, upstream, tmp_path, monkeypatch):
    t = make.token()
    assert make(ca_file="")("GET", "/api/api/ok", t).status == 502                    # not signed by a known CA
    (tmp_path / "o").mkdir()
    other, _ = _cert(tmp_path / "o", "other.example.com")
    assert make(ca_file=str(other))("GET", "/api/api/ok", t).status == 502
    px = make()
    for k in ("NO_PROXY", "no_proxy", "https_proxy"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")                          # the environment does not redirect the secret
    assert px("GET", "/api/api/ok", t).status == 200
    n = len(upstream.seen)
    px.app.services["api"].private = False
    r = px("GET", "/api/api/ok", t)
    assert r.status == 502 and "内网" in r.text and len(upstream.seen) == n


def test_a_name_that_points_to_another_host_gets_no_secret(make, upstream):
    """The certificate must fit the name in the policy, although the connection goes to an address."""
    px = make()
    px.app.services["api"].host = "localhost.localdomain"
    import adss.egress as eg
    real = eg.resolve

    async def here(rule, host, port):
        return "127.0.0.1"
    eg.resolve = here
    try:
        assert px("GET", "/api/api/ok", make.token()).status == 502 and not upstream.seen
    finally:
        eg.resolve = real


# ---------- configuration ----------

GOOD = {"upstream": "https://api.example.com", "secret": "vault://a/b", "agents": {"coder": [{"methods": ["GET"], "path": "/x"}]}}


@pytest.mark.parametrize("change", [
    {"upstream": "http://api.example.com"}, {"upstream": "https://10.0.0.1"}, {"upstream": "https://api.example.com/v1"}, {"upstream": "https://u:p@api.example.com"}, {"upstream": "https://localhost"},
    {"secret": SECRET}, {"secret": ""}, {"extra": 1}, {"agents": {}}, {"agents": {"coder": []}}, {"private": "yes"}, {"timeout": 0}, {"max_up_mb": True},
    {"auth": {"type": "query"}}, {"auth": {"type": "basic", "user": "a:b"}}, {"auth": {"type": "header", "name": "Host"}}, {"auth": {"type": "header", "name": "X\r\nY"}},
    {"auth": {"type": "header", "name": "X-Key", "prefix": "a\r\nb"}}, {"auth": {"type": "bearer", "name": "x"}},
    *({"forward_headers": [h]} for h in ("Authorization", "Cookie", "Host", "X-Forwarded-For", "X-HTTP-Method-Override", "Transfer-Encoding", "Range", "a b")),
    *({"agents": {"coder": [r]}} for r in ({"methods": ["GET"]}, {"path": "/x"}, {"methods": "GET", "path": "/x"}, {"methods": ["CONNECT"], "path": "/x"}, {"methods": ["get"], "path": "/x"},
                                           {"methods": ["GET"], "path": "/**"}, {"methods": ["GET"], "path": "/*"}, {"methods": ["GET"], "path": "/x*"}, {"methods": ["GET"], "path": "/a/**/b"}, {"methods": ["GET"], "path": "/a/../b"},
                                           {"methods": ["GET"], "path": "x"}, {"methods": ["GET"], "path": "/a//b"}, {"methods": ["GET"], "path": "/a%2fb"}, {"methods": ["GET"], "path": "/x", "query": ["a"]},
                                           {"git": "/acme/*"}, {"git": "/acme/shop.git", "access": "admin"}, {"git": "/a.git", "methods": ["GET"]}, "GET /x"))])
def test_a_bad_configuration_is_refused(tmp_path, change):
    f = tmp_path / "c.yaml"
    f.write_text(yaml.safe_dump({"services": {"api": GOOD}}))
    assert credproxy.load(f)["api"].netloc == "api.example.com"
    f.write_text(yaml.safe_dump({"services": {"api": GOOD | change}}))
    with pytest.raises((ValueError, OSError)):
        credproxy.load(f)


def test_the_example_loads():
    assert set(credproxy.load(Path(__file__).parent.parent / "examples/credproxy.yaml")) == {"github-git", "github-api"}


def test_check_and_token_commands(make, person, tmp_path, monkeypatch):
    make()
    f = str(tmp_path / "cp.yaml")
    code, out = person("cred-proxy", "check", f)
    assert code == 2 and "somebody-else 没有有效身份" in out and "test/api" not in out
    secretstore.put("test/api", SECRET, ["coder"])
    assert "没有授权给 adss-cred-proxy" in person("cred-proxy", "check", f)[1]
    secretstore.put("test/api", SECRET, ["coder", credproxy.AUDIENCE])
    assert "直接授权给 coder" in person("cred-proxy", "check", f)[1]
    monkeypatch.setattr("sys.stdin.read", lambda: make.secret + "\n", raising=False)
    code, out = person("cred-proxy", "token", "coder", "--service", "api", tty=False)
    assert code == 0 and identity.check(out.strip(), credproxy.AUDIENCE, "use:api")
    assert person("cred-proxy", "serve", f, "--service", "api")[0] == 3  # needs --socket


# ---------- real programs ----------

def _git(cwd, *args, env=None):
    clean = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
             "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.com", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.com"}
    return subprocess.run(["git", *args], cwd=cwd, env=clean | (env or {}), capture_output=True, text=True, timeout=60)


@pytest.mark.skipif(not BACKEND.exists(), reason="git http-backend is not installed")
def test_real_git_clones_and_pushes_only_what_the_rules_name(make, upstream, tmp_path):
    for name in ("shop", "docs", "payroll"):
        repo = upstream.repos / "acme" / f"{name}.git"
        repo.mkdir(parents=True)
        _git(repo, "init", "-q", "--bare", "-b", "main")
        _git(repo, "config", "http.receivepack", "true")
    px, t, work = make(), make.token(), tmp_path / "work"
    url = f"http://127.0.0.1:{px.port}/git/acme"
    env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.http://127.0.0.1:{px.port}/.extraHeader", "GIT_CONFIG_VALUE_0": f"X-ADSS-Token: {t}"}
    r = _git(tmp_path, "clone", "-q", f"{url}/shop.git", str(work), env=env)
    assert r.returncode == 0, r.stderr
    (work / "a.txt").write_text("hello\n")
    (work / "big.bin").write_bytes(os.urandom(3_000_000))  # above http.postBuffer: git sends it in chunks
    _git(work, "add", "."), _git(work, "commit", "-qm", "1")
    r = _git(work, "push", "-q", "origin", "HEAD:main", env=env)
    assert r.returncode == 0, r.stderr
    r = _git(tmp_path, "clone", "-q", f"http://x:{t}@127.0.0.1:{px.port}/git/acme/shop.git", str(tmp_path / "second"))  # as the password of a URL
    assert r.returncode == 0 and (tmp_path / "second/big.bin").read_bytes() == (work / "big.bin").read_bytes(), r.stderr
    assert _git(tmp_path, "clone", "-q", f"{url}/docs.git", str(tmp_path / "docs"), env=env).returncode == 0
    r = _git(work, "push", "-q", f"{url}/docs.git", "HEAD:main", env=env)  # read only
    assert r.returncode != 0 and "403" in r.stderr
    r = _git(tmp_path, "clone", "-q", f"{url}/payroll.git", str(tmp_path / "p"), env=env)  # the bot can read it, the rules do not name it
    assert r.returncode != 0 and "403" in r.stderr
    assert not any("payroll" in x[1] for x in upstream.seen) and not any("docs" in x[1] and "receive" in x[1] for x in upstream.seen)
    assert _git(tmp_path, "clone", "-q", f"{url}/shop.git", str(tmp_path / "n")).returncode != 0  # no token
    leaked = subprocess.run(["grep", "-rlF", SECRET, str(work), str(tmp_path / "second"), os.environ["HOME"], os.environ["ADSS_HOME"]], capture_output=True, text=True)
    assert leaked.stdout == ""


@pytest.mark.skipif(not shutil.which("gh"), reason="gh is not installed")
def test_real_gh_over_a_unix_socket(make, upstream, tmp_path):
    path = Path("/tmp") / f"adss-cp-{os.getpid()}.sock"
    try:
        make(only="api", path=path)
        assert path.stat().st_mode & 0o007 == 0
        env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "GH_CONFIG_DIR": str(tmp_path / "gh"), "GH_TOKEN": make.token(), "GH_NO_UPDATE_NOTIFIER": "1"}
        gh = lambda *a: subprocess.run([shutil.which("gh"), *a], env=env, capture_output=True, text=True, timeout=30)
        assert gh("config", "set", "http_unix_socket", str(path)).returncode == 0
        r = gh("api", "api/ok?page=1")
        assert r.returncode == 0 and json.loads(r.stdout) == {"ok": True}, r.stderr
        assert last(upstream)[1] == "/api/ok?page=1" and last(upstream)[2]["authorization"] == f"Bearer {SECRET}"
        r = gh("api", "-X", "DELETE", "api/ok")
        assert r.returncode != 0 and "403" in r.stderr and len(upstream.seen) == 1
    finally:
        path.unlink(missing_ok=True)
