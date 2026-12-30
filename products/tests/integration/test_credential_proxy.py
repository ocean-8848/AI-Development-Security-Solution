"""K15 credential proxy with the keys of K11 and the identities of K12, against a real HTTPS server on this machine, with a real git and, when installed, a real gh."""
import base64
import http.client
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from credential_management import credential_vault
from execution_control.agent_stop import StopControl
from credential_proxy import proxy_service
from inspection_runtime.state_store import Audit
from nonhuman_identity import agent_identities
from security_policies import outbound_addresses
from tool_testing import https_service
from tool_testing.https_service import SECRET


# ---------- normal use ----------

def test_the_upstream_gets_the_secret_and_the_agent_never_sees_it(make, upstream, events):
    px, t = make(), make.token()
    r = px("POST", "/api/api/ok?page=2&state=open", t, b'{"a":1}', {"Content-Type": "application/json"})
    assert (r.status, r.text) == (200, '{"ok": true}')
    method, path, h, body = upstream.last()
    assert (method, path, body) == ("POST", "/api/ok?page=2&state=open", b'{"a":1}')
    assert h["authorization"] == f"Bearer {SECRET}" and h["host"] == f"localhost:{upstream.server_port}" and h["content-type"] == "application/json"
    e = events()[-1]
    assert (e["agent"], e["service"], e["method"], e["path"], e["query"], e["status"], e["decision"]) == ("coder", "api", "POST", "/api/ok", ["page", "state"], 200, "allow")
    log = Audit().path.read_text()
    assert SECRET not in log and t not in log and e["lease"] in log


def test_a_header_key_and_a_basic_user(make, upstream):
    px = make(auth={"type": "header", "name": "X-Api-Key", "prefix": "k "}, forward_headers=["x-github-api-version"])
    assert px("GET", "/api/api/ok", make.token(), headers={"X-Api-Key": "mine", "X-GitHub-Api-Version": "2022"}).status == 200
    h = upstream.last()[2]
    assert h["x-api-key"] == f"k {SECRET}" and "authorization" not in h and h["x-github-api-version"] == "2022"
    assert px("GET", "/git/acme/shop.git/info/refs?service=git-upload-pack", make.token()).status == 404  # no such repository, but the server took the Basic secret


ORDINARY = ["/files/pub/a/b.txt", "/files/pub/a%20b", "/files/pub/%E6%96%87.md", "/files/pub/a/", "/files/pub/a@1:b"]


def test_ordinary_paths_arrive_unchanged(make, upstream):
    px, t = make(), make.token()
    assert all(px("GET", "/api" + p, t).status == 200 for p in ORDINARY)
    assert [x[1] for x in upstream.seen] == ORDINARY


# ---------- identity ----------

def test_only_a_valid_token_for_this_proxy_and_service(make, upstream, events):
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
    agent_identities.revoke_agent("coder", "test")
    assert px("GET", "/api/api/ok", t).status == 401
    assert not upstream.seen


def test_failed_logins_do_not_fill_the_log(make, events):
    px = make()
    for _ in range(30):
        px("GET", "/api/api/ok", "wrong")
    assert len(events("cred_proxy_auth_failed")) == proxy_service.AUTH_LIMIT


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


def test_what_no_rule_allows_is_refused_before_the_vault_is_read(make, upstream, events):
    px, t = make(), make.token()
    assert [x for x in REFUSED if px(*x, t).status not in (400, 403)] == []
    assert not upstream.seen and not events("secret_lease")


def test_a_client_cannot_add_credentials_or_routing(make, upstream):
    mine = {"Authorization": "Bearer mine", "Cookie": "a=1", "X-Forwarded-Host": "evil.example.com", "X-HTTP-Method-Override": "DELETE", "Host": "evil.example.com",
            "X-Original-URL": "/admin", "Proxy-Authorization": "Basic eA==", "Range": "bytes=0-4", "Accept-Encoding": "gzip", "Connection": "authorization", "X-Custom": "1"}
    assert make()("GET", "/api/api/ok", make.token(), headers=mine).status == 200
    names = [k for k, _ in upstream.seen[-1][2]]
    assert sorted(names) == ["accept", "accept-encoding", "authorization", "connection", "host", "user-agent"]
    assert upstream.last()[2]["authorization"] == f"Bearer {SECRET}" and upstream.last()[2]["accept-encoding"] == "identity"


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

def test_an_echo_of_the_secret_is_masked(make, events):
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


def test_head_and_put(make, upstream):
    px = make(rules=[{"methods": ["HEAD", "PUT"], "path": "/api/ok"}])
    r = px("HEAD", "/api/api/ok", make.token())
    assert (r.status, r.getheader("Content-Length"), r.text) == (200, "12", "")
    assert px("PUT", "/api/api/ok", make.token(), b"").status == 200 and upstream.last()[2]["content-length"] == "0"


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

def test_size_limits(make, upstream, events):
    px, t = make(max_up_mb=0.1, max_down_mb=0.1), make.token()
    assert px("POST", "/api/api/ok", t, b"x" * 100_001).status == 413 and not upstream.seen
    r = px("POST", "/api/api/ok", t, iter([b"x" * 60_000, b"y" * 60_000]))  # sent in chunks, without a length
    time.sleep(0.3)
    assert r.status == 413 and not upstream.seen and upstream.broken  # the upstream never gets a complete request
    with pytest.raises(http.client.IncompleteRead):
        px("GET", "/api/api/endless", t)
    assert "上限" in events()[-1]["reason"] and px("POST", "/api/api/ok", t, b"x" * 90_000).status == 200


def test_a_refusal_reaches_a_client_that_is_still_sending(make, upstream):
    px, t = make(max_up_mb=0.1), make.token()
    big = b"x" * 3_000_000  # more than the buffers of a connection hold: the client reads only after it has sent all of it
    assert px("POST", "/api/api/ok", t, big).status == 413
    assert px("POST", "/api/api/ok", t, iter([big[:60_000]] * 50)).status == 413
    assert px("POST", "/api/api/ok", "", big).status == 401
    assert px("POST", "/api/elsewhere", t, big).status == 403 and not [x for x in upstream.seen if x[1] == "/elsewhere"]
    start = time.time()  # nothing is left to read: no wait
    assert px("GET", "/api/elsewhere", t).status == 403 and time.time() - start < 1


def test_the_rest_of_a_refused_request_is_read_only_up_to_a_limit(make, monkeypatch):
    px, t = make(max_up_mb=0.1), make.token()
    head = f"POST /api/api/ok HTTP/1.1\r\nHost: x\r\nX-ADSS-Token: {t}\r\nContent-Length: 900000000\r\n\r\n".encode()
    monkeypatch.setattr(proxy_service, "REST_SECONDS", 0.5)
    start = time.time()
    assert px.raw(head).startswith(b"HTTP/1.1 413") and 0.4 < time.time() - start < 3  # the client sends nothing more
    monkeypatch.setattr(proxy_service, "REST_SECONDS", 60)
    monkeypatch.setattr(proxy_service, "REST_BYTES", 1_000_000)
    with pytest.raises(OSError):  # the client goes on without end
        px.raw(head + b"x" * 50_000_000)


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


def test_a_client_that_leaves_ends_the_request(make, upstream, events):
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

def test_the_kill_switch_stops_new_and_running_requests(make, upstream, monkeypatch, events):
    monkeypatch.setattr(proxy_service, "KILL_POLL", 0.1)
    px, t = make(), make.token()
    threading.Timer(0.6, lambda: StopControl().kill("coder", "incident")).start()
    start = time.time()
    with pytest.raises(http.client.IncompleteRead):
        px("GET", "/api/api/drip", t)
    assert time.time() - start < 5 and "Kill Switch" in events()[-1]["reason"]
    n = len(upstream.seen)
    assert px("GET", "/api/api/ok", t).status == 403 and len(upstream.seen) == n


def test_a_stop_is_confirmed_only_when_no_request_is_left(make, upstream):
    """AGT-23: the proxy registers a request before it reads the switch, so the confirmation of a stop waits for it."""
    px, t, stop = make(), make.token(), StopControl()
    with socket.create_connection(("127.0.0.1", px.port)) as s:
        s.sendall(f"GET /api/api/drip HTTP/1.1\r\nHost: x\r\nX-ADSS-Token: {t}\r\n\r\n".encode())
        s.recv(100)
        stop.kill("coder", "incident")
        effect = stop.stop_effect("coder")
        assert effect["verified"] is None and "凭证代理" in effect["left"][0]
        effect = stop.confirm_stop("coder", 8)  # the proxy ends it, the client does not
        assert effect["verified"] and not effect["left"]


def test_a_request_that_cannot_be_registered_is_refused(make, upstream, monkeypatch):
    import sqlite3

    def broken(*a):
        raise sqlite3.OperationalError("x")
    monkeypatch.setattr(StopControl, "begin", broken)
    assert make()("GET", "/api/api/ok", make.token()).status == 403 and not upstream.seen


def test_an_unreadable_kill_switch_counts_as_on(make, upstream, monkeypatch):
    import sqlite3

    def broken(self, agent):
        raise sqlite3.OperationalError("x")
    px, t = make(), make.token()  # before the fault: issuing a token reads the switch too
    monkeypatch.setattr(StopControl, "killed", broken)
    assert px("GET", "/api/api/ok", t).status == 403 and not upstream.seen
    with pytest.raises(sqlite3.OperationalError):  # and no token without the switch
        make.token()


def test_a_disabled_or_rotated_key_works_from_the_next_request(make, upstream):
    px, t = make(), make.token()
    assert px("GET", "/api/api/ok", t).status == 200
    credential_vault.put("test/api", "second-value-0002", [proxy_service.AUDIENCE])
    assert px("GET", "/api/api/ok", t).status == 200 and upstream.last()[2]["authorization"] == "Bearer second-value-0002"
    credential_vault.disable("test/api", "leak")
    n = len(upstream.seen)
    assert px("GET", "/api/api/ok", t).status == 503 and len(upstream.seen) == n


@pytest.mark.parametrize("value", ["short", "with\nnewline-0001", "with space 0001"])
def test_a_value_that_cannot_be_masked_or_sent_is_not_used(make, upstream, value):
    credential_vault.put("test/api", value, [proxy_service.AUDIENCE])
    assert make()("GET", "/api/api/ok", make.token()).status == 503 and not upstream.seen


# ---------- the connection to the upstream ----------

def test_private_addresses_and_wrong_certificates_are_refused(make, upstream, tmp_path, monkeypatch):
    t = make.token()
    assert make(ca_file="")("GET", "/api/api/ok", t).status == 502                    # not signed by a known CA
    (tmp_path / "o").mkdir()
    other, _ = https_service.certificate(tmp_path / "o", "other.example.com")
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
    real = outbound_addresses.resolve

    async def here(rule, host, port):
        return "127.0.0.1"
    outbound_addresses.resolve = here
    try:
        assert px("GET", "/api/api/ok", make.token()).status == 502 and not upstream.seen
    finally:
        outbound_addresses.resolve = real


# ---------- configuration ----------

def test_check_and_token_commands(make, person, tmp_path, monkeypatch):
    make()
    f = str(tmp_path / "cp.yaml")
    code, out = person("credential-proxy", "check", f)
    assert code == 2 and "somebody-else 没有有效身份" in out and "test/api" not in out
    credential_vault.put("test/api", SECRET, ["coder"])
    assert "没有授权给 adss-cred-proxy" in person("credential-proxy", "check", f)[1]
    credential_vault.put("test/api", SECRET, ["coder", proxy_service.AUDIENCE])
    assert "直接授权给 coder" in person("credential-proxy", "check", f)[1]
    monkeypatch.setattr("sys.stdin.read", lambda: make.secret + "\n", raising=False)
    code, out = person("credential-proxy", "token", "coder", "--service", "api", tty=False)
    assert code == 0 and agent_identities.check(out.strip(), proxy_service.AUDIENCE, "use:api")
    assert person("credential-proxy", "serve", f, "--service", "api")[0] == 3  # needs --socket


def test_a_token_for_a_person_needs_the_login_of_that_person(make, person, monkeypatch):
    secret = agent_identities.create("helper", agent_identities.asset_of("coder"), "dev", {proxy_service.AUDIENCE: ["use:api"]})  # mode obo: nothing without a user
    monkeypatch.setattr("sys.stderr.isatty", lambda: True, raising=False)
    ask = ("credential-proxy", "token", "helper", "--service", "api")

    def typed(*words):
        answers = iter(words)
        monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    typed(secret)
    assert person(*ask)[0] == 3
    typed("a wrong passphrase", secret)
    assert person(*ask, "--user", "dev")[0] == 3
    typed("correct horse battery", secret)
    code, out = person(*ask, "--user", "dev")
    claims = agent_identities.check(out.strip().splitlines()[-1], proxy_service.AUDIENCE, "use:api")
    assert code == 0 and (claims["sub"], claims["act"]["sub"]) == ("dev", "helper")


# ---------- real programs ----------

def _git(cwd, *args, env=None):
    clean = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
             "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.com", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.com"}
    return subprocess.run(["git", *args], cwd=cwd, env=clean | (env or {}), capture_output=True, text=True, timeout=60)


@pytest.mark.skipif(not https_service.BACKEND.exists(), reason="git http-backend is not installed")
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
        assert upstream.last()[1] == "/api/ok?page=1" and upstream.last()[2]["authorization"] == f"Bearer {SECRET}"
        r = gh("api", "-X", "DELETE", "api/ok")
        assert r.returncode != 0 and "403" in r.stderr and len(upstream.seen) == 1
    finally:
        path.unlink(missing_ok=True)
