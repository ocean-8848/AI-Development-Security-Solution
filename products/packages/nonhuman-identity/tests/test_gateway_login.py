"""K12 the login for the AI gateway: a person gets a short-lived token from the company provider, and LiteLLM accepts nothing else. The provider is a small real issuer on this machine."""
import asyncio
import base64
import hashlib
import importlib.util
import json
import os
import shlex
import socket
import subprocess
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

import httpx2
import jwt
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa

from execution_control import stop_reasons
from human_approval import reviewers
from inspection_runtime.data_types import home
from inspection_runtime.state_store import db
from nonhuman_identity import company_login, company_login_command, gateway_login
from tool_testing.people import seed
from tool_testing.places import TOOLS

CLIENT = "ai-gateway-cli"
KEY, OTHER = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))


class Issuer:
    """Discovery, the public key, a login page that says yes at once, and a token endpoint for a public client: PKCE and no secret."""

    def __init__(self):
        self.codes, self.claims, outer = {}, {}, self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, body, code=200, **headers):
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def do_GET(self):
                url = urlsplit(self.path)
                if url.path == "/.well-known/openid-configuration":
                    return self.answer({"issuer": outer.url, "jwks_uri": f"{outer.url}/keys", "authorization_endpoint": f"{outer.url}/auth", "token_endpoint": f"{outer.url}/token",
                                        "code_challenge_methods_supported": ["S256"]})
                if url.path == "/keys":
                    return self.answer({"keys": [{**jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True), "kid": "k1", "use": "sig"}]})
                q = {k: v[0] for k, v in parse_qs(url.query).items()}
                assert q["response_type"] == "code" and q["code_challenge_method"] == "S256" and "openid" in q["scope"].split()
                outer.codes["c1"] = q
                self.answer({}, 302, Location=f"{q['redirect_uri']}?{urlencode({'code': 'c1', 'state': q['state']})}")

            def do_POST(self):
                form = dict(parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
                q = outer.codes.pop(form.get("code"), None)
                proof = base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
                if not q or (q["code_challenge"], q["redirect_uri"], q["client_id"]) != (proof, form["redirect_uri"], form["client_id"]) or "client_secret" in form:
                    return self.answer({"error": "invalid_grant"}, 400)
                self.answer({"id_token": outer.token(**{"nonce": q["nonce"], **outer.claims}), "access_token": "not-for-the-gateway"})
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, args=(0.02,), daemon=True).start()

    def token(self, key=KEY, **claims):
        now = int(time.time())
        t = {"iss": self.url, "sub": "s-dev", "aud": CLIENT, "iat": now, "exp": now + 600, "groups": ["all-staff"], **claims}
        return jwt.encode({k: v for k, v in t.items() if v is not None}, key, "RS256", headers={"kid": "k1"})


@pytest.fixture
def idp(monkeypatch, tmp_path):
    i = Issuer()
    monkeypatch.setattr(company_login, "_providers", {})
    f = tmp_path / "company-login.yaml"
    f.write_text(yaml.safe_dump({"allow_http_localhost": True, "login": {
        "issuer": i.url, "person": {"claim": "sub", "map": {"s-dev": "dev"}}, "roles": {"claim": "groups", "map": {"all-staff": "employee"}}, "gateway": {"client_id": CLIENT}}}), "utf-8")
    monkeypatch.setenv("COMPANY_LOGIN", str(f))
    seed("dev", "dev", "employee", "010-0000", "correct horse battery")
    seed("root", "root", "admin", "010-0000", "correct horse battery")
    yield i
    i.srv.shutdown()
    i.srv.server_close()


@pytest.fixture
def service(idp):
    s = gateway_login.service(0)
    threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()
    s.server_close()


def browser(url):
    """What the browser of the person does with the address: it follows the provider back to this computer."""
    threading.Thread(target=lambda: httpx2.get(url, follow_redirects=True, trust_env=False), daemon=True).start()


def free():
    s = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    s.server_close()
    return s.server_port


# ---------- the token: what counts and what does not ----------

BAD = {  # case: (token, why it is refused)
    "expired": (lambda i: i.token(iat=int(time.time()) - 900, exp=int(time.time()) - 300), "ExpiredSignature"),
    "for another service": (lambda i: i.token(aud="company-web"), "签发给"),
    "for another service too": (lambda i: i.token(aud=[CLIENT, "company-web"], azp=CLIENT), "签发给"),
    "given to another client": (lambda i: i.token(azp="company-web"), "签发给"),
    "other key": (lambda i: i.token(key=OTHER), "InvalidSignature"),
    "other issuer": (lambda i: i.token(iss="https://login.evil.example"), "签发方"),
    "lives a day": (lambda i: i.token(exp=int(time.time()) + 86400), "max_lifetime"),
    "without an end": (lambda i: i.token(exp=None), "MissingRequiredClaim"),
    "nobody we know": (lambda i: i.token(sub="s-stranger"), "没有对应的人员"),
    "wrong group": (lambda i: i.token(groups=["dept-security"]), "没有确认"),
    "no signature": (lambda i: jwt.encode({"iss": i.url, "sub": "s-dev", "aud": CLIENT}, "", "none"), "算法"),
    "a virtual key": (lambda i: "sk-1234", "签发方"),
    "nothing": (lambda i: "", "签发方"),
}


def test_a_token_of_the_company_is_one_person(idp):
    assert gateway_login.gateway_user(idp.token())["id"] == "dev"


@pytest.mark.parametrize("case", BAD)
def test_every_other_token_is_refused(idp, case):
    make, why = BAD[case]
    with pytest.raises(company_login.OidcError, match=why):
        gateway_login.gateway_user(make(idp))


def test_a_person_who_left_is_refused_while_the_token_still_runs(idp):
    token = idp.token()
    assert gateway_login.gateway_user(token)
    reviewers.deactivate("dev", "root", lambda who: [])
    with pytest.raises(company_login.OidcError, match="已停用"):
        gateway_login.gateway_user(token)


def test_a_person_whose_gateway_keys_are_stopped_is_refused(idp):
    """The same stop that `model-gateway gateway-key block` writes. tests/integration/test_ai_gateway_deployment.py uses the command itself."""
    with db(stop_reasons.SCHEMA):
        stop_reasons.add("gateway_user", "dev", "a leaked token")
    with pytest.raises(company_login.OidcError, match="安全人员停用"):
        gateway_login.gateway_user(idp.token())


def test_without_a_gateway_in_the_configuration_nobody_gets_in(idp, monkeypatch, tmp_path):
    raw = yaml.safe_load((tmp_path / "company-login.yaml").read_text())
    del raw["login"]["gateway"]
    (tmp_path / "other.yaml").write_text(yaml.safe_dump(raw))
    monkeypatch.setenv("COMPANY_LOGIN", str(tmp_path / "other.yaml"))
    with pytest.raises(company_login.OidcError, match="gateway"):
        gateway_login.gateway_user(idp.token())


@pytest.mark.parametrize("gateway", [{}, {"client_id": ""}, {"client_id": 7}, {"client_id": "x", "audience": "y"}, []])
def test_a_wrong_gateway_section_is_an_error(idp, tmp_path, gateway):
    raw = yaml.safe_load((tmp_path / "company-login.yaml").read_text())
    raw["login"]["gateway"] = gateway
    (tmp_path / "bad.yaml").write_text(yaml.safe_dump(raw))
    with pytest.raises(company_login.OidcError):
        company_login.load(tmp_path / "bad.yaml")


# ---------- the command of the employee ----------

def command(*words):
    import argparse
    p = argparse.ArgumentParser()
    company_login_command.arguments(p)
    a = p.parse_args(words)
    return a.fn(a)


def test_the_command_prints_only_the_token_and_the_gateway_takes_it(idp, monkeypatch, capsys):
    monkeypatch.setattr(gateway_login.webbrowser, "open", browser)
    assert command("token", "--issuer", idp.url, "--client-id", CLIENT, "--port", str(free())) == 0
    got = capsys.readouterr()
    assert gateway_login.gateway_user(got.out.strip())["id"] == "dev" and got.out.count("\n") == 1
    assert "分钟" in got.err and got.out.strip() not in got.err


def test_a_browser_that_talks_and_stays_open_does_not_touch_the_token(idp, tmp_path):
    """`export X=$(… company-login token …)` reads standard output until nobody holds it any more, and a browser that this command starts stays open for hours."""
    script, stop = tmp_path / "browser.py", tmp_path / "stop"
    script.write_text(f"""import sys, time, urllib.request, pathlib
print("BROWSER NOISE", flush=True)
urllib.request.build_opener(urllib.request.ProxyHandler({{}})).open(sys.argv[1]).read()
end = time.time() + 60
while time.time() < end and not pathlib.Path({str(stop)!r}).exists():
    time.sleep(0.05)
""")
    code = "import sys; from nonhuman_identity.cli import main; sys.exit(main())"
    with open(tmp_path / "err", "w+") as err:
        p = subprocess.Popen([sys.executable, "-c", code, "company-login", "token", "--issuer", idp.url, "--client-id", CLIENT, "--port", str(free())], stdout=subprocess.PIPE, stderr=err, text=True,
                             env=os.environ | {"BROWSER": f"{shlex.quote(sys.executable)} {shlex.quote(str(script))} %s &"})
        try:
            out = p.communicate(timeout=30)[0]
        finally:
            stop.touch()
            p.kill()
        err.seek(0)
        said = err.read()
    assert p.returncode == 0, said
    assert out.count("\n") == 1 and gateway_login.gateway_user(out.strip())["id"] == "dev" and "BROWSER NOISE" in said


def test_the_login_and_the_service_do_not_look_up_the_name_of_this_computer(idp, monkeypatch):
    """`HTTPServer` asks for the name of 127.0.0.1. On a computer where nobody answers that takes 35 seconds, before the person sees anything."""
    asked, port = [], free()
    monkeypatch.setattr(socket, "getfqdn", lambda *a: asked.append(a) or "localhost")
    gateway_login.obtain(idp.url, CLIENT, port=port, show=browser)
    gateway_login.service(0).server_close()
    assert asked == []


@pytest.mark.parametrize("claims,why", [({"nonce": "of-another-login"}, "nonce"), ({"nonce": None}, "nonce"), ({"aud": "company-web"}, "签发给"), ({"exp": int(time.time()) + 86400}, "max_lifetime")])
def test_a_token_that_is_not_from_this_login_is_not_shown(idp, monkeypatch, claims, why):
    idp.claims = claims
    with pytest.raises(company_login.OidcError, match=why):
        gateway_login.obtain(idp.url, CLIENT, port=free(), show=browser)


def test_an_answer_with_another_state_does_not_end_the_login(idp):
    port, codes = free(), []

    def attacked(url):
        def go():
            for q in ("code=evil&state=guess", "code=evil", "error=access_denied&state=guess", "state=%ff"):
                codes.append(httpx2.get(f"http://127.0.0.1:{port}/callback?{q}", trust_env=False).status_code)
            codes.append(httpx2.get(f"http://127.0.0.1:{port}/else", trust_env=False).status_code)
            browser(url)
        threading.Thread(target=go, daemon=True).start()
    assert gateway_login.gateway_user(gateway_login.obtain(idp.url, CLIENT, port=port, show=attacked)[0])["id"] == "dev"
    assert codes == [400, 400, 400, 400, 404]


def test_a_login_that_nobody_finishes_ends(idp):
    with pytest.raises(company_login.OidcError, match="没有完成"):
        gateway_login.obtain(idp.url, CLIENT, port=free(), show=lambda url: None, wait=0.2)


def test_the_provider_says_no(idp):
    def no(url):
        q = parse_qs(urlsplit(url).query)
        browser(f"{q['redirect_uri'][0]}?{urlencode({'error': 'access_denied', 'state': q['state'][0]})}")
    with pytest.raises(company_login.OidcError, match="access_denied"):
        gateway_login.obtain(idp.url, CLIENT, port=free(), show=no)


def test_the_provider_must_use_https(idp):
    with pytest.raises(company_login.OidcError, match="https"):
        gateway_login.obtain("http://login.corp.example", CLIENT, port=free(), show=lambda url: None)


# ---------- the service beside LiteLLM ----------

def test_the_service_answers_for_one_token(idp, service):
    ask = lambda **k: httpx2.post(f"{service}/check", trust_env=False, **k)
    assert ask(json={"token": idp.token()}).json() == {"user": "dev"}
    r = ask(json={"token": idp.token(key=OTHER)})
    assert r.status_code == 401 and "user" not in r.json() and r.json()["reason"]
    for body in (b"", b"{", b"[]", b'{"token": 7}', b'{"token": "' + b"x" * 100_000 + b'"}'):
        assert ask(content=body).status_code in (400, 401, 413)
    assert httpx2.get(f"{service}/healthz", trust_env=False).status_code == 200
    assert httpx2.get(f"{service}/check", trust_env=False).status_code == 404


def test_only_this_computer_can_ask_the_service():
    s = gateway_login.service(0)
    s.server_close()
    assert s.server_address[0] == "127.0.0.1"


BROKEN = {"no file": lambda f, i: f.unlink(), "not YAML": lambda f, i: f.write_text("login: [", "utf-8"), "a wrong field": lambda f, i: f.write_text("logins: {}", "utf-8"),
          "no gateway": lambda f, i: f.write_text("login:", "utf-8"), "the provider is away": lambda f, i: (i.srv.shutdown(), i.srv.server_close())}


@pytest.mark.parametrize("case", BROKEN)
def test_what_the_administrator_must_repair_is_not_a_bad_token(idp, service, hook, tmp_path, case):
    """Another login does not help, and what is broken is nobody's business but the administrator's: it stands in the audit log."""
    token = idp.token()
    BROKEN[case](tmp_path / "company-login.yaml", idp)
    r = httpx2.post(f"{service}/check", json={"token": token}, trust_env=False)
    assert (r.status_code, r.json()) == (503, {"reason": "现在不能核对令牌"})
    last = json.loads((home() / "audit.jsonl").read_text("utf-8").splitlines()[-1])
    assert last["event"] == "company_login_denied" and len(last["reason"]) > 8
    with pytest.raises(ProxyException) as e:
        hook(token)
    assert e.value.code == 503 and "重新登录" not in e.value.message


def test_a_broken_directory_is_no_yes(idp, service, monkeypatch):
    def broken(token):
        raise OSError("disk")
    monkeypatch.setattr(gateway_login, "gateway_user", broken)
    r = httpx2.post(f"{service}/check", json={"token": idp.token()}, trust_env=False)
    assert r.status_code == 503 and "disk" not in r.text


# ---------- the hook of LiteLLM ----------
# The two classes stand in for litellm.proxy._types of 1.115.1, where the hook gets them. They take only the fields that this version has.

class ProxyException(Exception):
    def __init__(self, message, type, param, code):
        self.message, self.code = message, int(code)


class UserAPIKeyAuth:
    def __init__(self, *, api_key, user_id, user_role, allowed_routes, rpm_limit):
        self.api_key, self.user_id, self.user_role, self.allowed_routes, self.rpm_limit = api_key, user_id, user_role, allowed_routes, rpm_limit


BODY = {"model": "claude-sonnet", "messages": [{"role": "user", "content": "hello"}]}
YES = (200, b'{"action": "NONE"}')


class Guardrail:
    """Stands in for `content-protection gateway-guardrails serve`: it keeps what it was asked and gives the answer that the test wants."""

    def __init__(self):
        self.asked, self.says, outer = [], YES, self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                outer.asked.append((self.path, self.headers["Authorization"], json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(outer.says[0])
                self.end_headers()
                self.wfile.write(outer.says[1])
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/litellm/request-body"
        threading.Thread(target=self.srv.serve_forever, args=(0.02,), daemon=True).start()


@pytest.fixture
def guardrail(monkeypatch):
    g = Guardrail()
    monkeypatch.setenv("GATEWAY_BODY_CHECK_URL", g.url)
    monkeypatch.setenv("GATEWAY_GUARDRAILS_TOKEN", "t" * 24)
    yield g
    g.srv.shutdown()
    g.srv.server_close()


async def read_request_body(request):
    """In place of litellm.proxy.common_utils.http_parsing_utils of 1.115.1: the interface reads the body with the same function, which keeps the result."""
    if isinstance(request.body, Exception):
        raise request.body
    return request.body


@pytest.fixture
def hook(service, guardrail, monkeypatch):
    kinds = types.ModuleType("litellm.proxy._types")
    kinds.ProxyException, kinds.UserAPIKeyAuth = ProxyException, UserAPIKeyAuth
    client = types.ModuleType("httpx")  # LiteLLM has httpx, this environment has its successor with the same functions
    client.AsyncClient = httpx2.AsyncClient
    parsing = types.ModuleType("litellm.proxy.common_utils.http_parsing_utils")
    parsing.read_request_body = read_request_body
    for name, m in {"litellm": types.ModuleType("litellm"), "litellm.proxy": types.ModuleType("litellm.proxy"), "litellm.proxy._types": kinds,
                    "litellm.proxy.common_utils": types.ModuleType("litellm.proxy.common_utils"), parsing.__name__: parsing, "httpx": client}.items():
        monkeypatch.setitem(sys.modules, name, m)
    monkeypatch.setenv("GATEWAY_LOGIN_URL", f"{service}/check")
    settings = yaml.safe_load((TOOLS / "deploy/services/litellm-gateway/config/litellm.yaml").read_text("utf-8"))["general_settings"]
    module, _, name = settings["custom_auth"].partition(".")  # LiteLLM looks for the module beside its configuration
    spec = importlib.util.spec_from_file_location(module, TOOLS / "deploy/services/litellm-gateway/config" / f"{module}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    at = lambda path, body, headers: types.SimpleNamespace(scope={"type": "http", "path": path}, body=body, headers=types.SimpleNamespace(items=lambda: headers))
    return lambda key, path="/v1/messages", request=None, body=BODY, headers=(): asyncio.run(getattr(m, name)(request=request or at(path, body, list(headers)), api_key=key))


def test_litellm_learns_which_person_asks(idp, hook, monkeypatch):
    token = idp.token()
    who = hook(token)
    assert who.rpm_limit == 60
    monkeypatch.setenv("GATEWAY_RPM_PER_PERSON", "7")
    assert hook(token).rpm_limit == 7
    assert (who.user_id, who.user_role, who.allowed_routes) == ("dev", "internal_user", ["/v1/messages", "/v1/chat/completions", "/v1/models"])
    assert token not in who.api_key and hook(idp.token(exp=int(time.time()) + 900)).api_key == who.api_key  # limits do not start again with the next token


@pytest.mark.parametrize("path", ["/v1/messages", "/v1/chat/completions", "/v1/models"])
def test_the_hook_opens_three_paths(idp, hook, path):
    assert hook(idp.token(), path).user_id == "dev"


@pytest.mark.parametrize("path", ["/anthropic/../v1/messages", "/anthropic/v1/messages", "/v1/messages/count_tokens", "/v1/messages/", "//v1/messages", "/v1/responses", "/key/generate", "/", "", None, 7])
def test_the_hook_refuses_every_other_path_also_with_a_good_token(idp, hook, path):
    """LiteLLM grants a route with everything below it, and its group for models has interfaces that ask no guardrail."""
    with pytest.raises(ProxyException) as e:
        hook(idp.token(), path)
    assert e.value.code == 404


@pytest.mark.parametrize("request_", [types.SimpleNamespace(), types.SimpleNamespace(scope=None), types.SimpleNamespace(scope={}), object()])
def test_the_hook_refuses_a_request_whose_path_it_cannot_read(idp, hook, request_):
    with pytest.raises(ProxyException) as e:
        hook(idp.token(), request=request_)
    assert e.value.code == 404


@pytest.mark.parametrize("case", BAD)
def test_the_hook_refuses_what_the_service_refuses(idp, hook, case):
    make, why = BAD[case]
    with pytest.raises(ProxyException) as e:
        hook(make(idp))
    assert e.value.code == 401 and why in e.value.message


def test_the_hook_refuses_a_person_who_left(idp, hook):
    token = idp.token()
    assert hook(token)
    reviewers.deactivate("dev", "root", lambda who: [])
    with pytest.raises(ProxyException) as e:
        hook(token)
    assert e.value.code == 401


def test_the_hook_refuses_everybody_when_the_service_is_down(idp, hook, monkeypatch):
    monkeypatch.setenv("GATEWAY_LOGIN_URL", f"http://127.0.0.1:{free()}/check")
    with pytest.raises(ProxyException) as e:
        hook(idp.token())
    assert e.value.code == 503


@pytest.mark.parametrize("answer", [b"{}", b"[]", b"yes", b'{"user": ""}', b'{"user": 7}'])
def test_the_hook_refuses_an_answer_that_names_nobody(idp, hook, monkeypatch, answer):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *a):
            pass
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
    monkeypatch.setenv("GATEWAY_LOGIN_URL", f"http://127.0.0.1:{s.server_port}/check")
    with pytest.raises(ProxyException) as e:
        hook(idp.token())
    s.shutdown()
    assert e.value.code == 503


# ---------- the hook and the body of a request ----------

@pytest.mark.parametrize("path", ["/v1/messages", "/v1/chat/completions"])
def test_the_hook_shows_the_whole_body_to_the_guardrail(idp, hook, guardrail, path):
    """LiteLLM shows it only a part. What the parts are is in packages/content-protection/tests/test_gateway_guardrails.py."""
    body = BODY | {"system": "x", "mcp_servers": [{"url": "https://mcp.example.com"}]}
    assert hook(idp.token(), path, body=body, headers=[("Anthropic-Beta", "a"), ("anthropic-beta", "b"), ("anthropic-version", "c"), ("cookie", "d"), ("authorization", "e")]).user_id == "dev"
    assert guardrail.asked == [("/litellm/request-body", "Bearer " + "t" * 24, {"path": path, "headers": [["anthropic-beta", "a"], ["anthropic-beta", "b"], ["anthropic-version", "c"]], "body": body})]


def test_the_hook_refuses_what_the_guardrail_refuses(idp, hook, guardrail):
    guardrail.says = (200, '{"action": "BLOCKED", "blocked_reason": "网关不能检查字段 system"}'.encode())
    with pytest.raises(ProxyException) as e:
        hook(idp.token())
    assert e.value.code == 400 and "system" in e.value.message


@pytest.mark.parametrize("says", [(200, b"{}"), (200, b"[]"), (200, b"yes"), (200, b'{"action": "GUARDRAIL_INTERVENED"}'), (200, b'{"action": ["NONE"]}'), (404, b"Not Found"), (401, b'{"action": "NONE"}'),
                                  (500, b'{"action": "NONE"}')])
def test_only_a_clear_yes_of_the_guardrail_counts(idp, hook, guardrail, says):
    guardrail.says = says
    with pytest.raises(ProxyException) as e:
        hook(idp.token())
    assert e.value.code == 503


def test_without_the_guardrail_nothing_goes_out(idp, hook, monkeypatch):
    monkeypatch.setenv("GATEWAY_BODY_CHECK_URL", f"http://127.0.0.1:{free()}/litellm/request-body")
    with pytest.raises(ProxyException) as e:
        hook(idp.token())
    assert e.value.code == 503
    assert hook(idp.token(), "/v1/models").user_id == "dev"  # it has no body, and nothing of it reaches a provider


@pytest.mark.parametrize("body", [ProxyException("Invalid JSON", "x", None, 400), OSError("gone"), {"model": "\ud800"}, {"model": float("nan")}, {"file": object()}])
def test_a_body_that_cannot_be_read_is_refused(idp, hook, guardrail, body):
    """Another exception than ProxyException would be a fall back to virtual keys in one mode of LiteLLM."""
    with pytest.raises(ProxyException) as e:
        hook(idp.token(), body=body)
    assert e.value.code in (400, 503) and guardrail.asked == []


def test_a_stranger_gets_no_check_of_a_body(idp, hook, guardrail):
    with pytest.raises(ProxyException) as e:
        hook(idp.token(key=OTHER))
    assert e.value.code == 401 and guardrail.asked == []
