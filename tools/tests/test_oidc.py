"""K12 with a company identity provider: a small fake issuer on this machine. test_oidc_real.py uses real ones."""
import base64
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, urlsplit

import jwt
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from adss import assets, gate, identity, mcphub, oidc, people, secretstore
from adss.store import Audit, db
from test_governance import CARD
from test_mcphub import EXAMPLE as mcphub_example, hub  # noqa: F401  (hub is a fixture)

HUB = "https://mcp-hub.corp.example/mcp"
BACK = "https://adss.corp.example/oidc/callback"
RSA = [rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2)]


class Issuer:
    """Discovery, keys and a token endpoint that checks PKCE and the client secret. `hits` counts what was asked."""

    def __init__(self, tls=None):
        self.keys, self.hits, self.codes, self.change = {"k1": RSA[0]}, [], {}, {}
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, body, code=200):
                self.send_response(code)
                if code == 302:
                    self.send_header("Location", body)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def do_GET(self):
                outer.hits.append(self.path)
                if self.path == "/.well-known/openid-configuration":
                    self.answer({"issuer": outer.url, "jwks_uri": f"{outer.url}/keys", "authorization_endpoint": f"{outer.url}/auth",
                                 "token_endpoint": f"{outer.url}/token", "code_challenge_methods_supported": ["S256"], **outer.change})
                elif self.path == "/keys":
                    self.answer({"keys": outer.jwks()})
                elif self.path == "/moved":
                    self.answer(f"{outer.url}/keys", 302)
                else:
                    self.answer({}, 404)

            def do_POST(self):
                outer.hits.append(self.path)
                form = dict(parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
                want = outer.codes.pop(form.get("code"), None)
                proof = base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
                basic = "Basic " + base64.b64encode(b"adss-web:web-secret-0123456789").decode()
                if not want or want["challenge"] != proof or want["redirect_uri"] != form.get("redirect_uri") or self.headers.get("Authorization") != basic:
                    return self.answer({"error": "invalid_grant"}, 400)
                self.answer({"id_token": want["token"], "access_token": "x"})
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        if tls:
            self.srv.socket = tls.wrap_socket(self.srv.socket, server_side=True)
        self.url = f"{'https' if tls else 'http'}://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def jwks(self):
        out = []
        for kid, k in self.keys.items():
            alg = {rsa.RSAPrivateKey: jwt.algorithms.RSAAlgorithm, ec.EllipticCurvePrivateKey: jwt.algorithms.ECAlgorithm}.get(type(k))
            alg = alg or next((a for t, a in ((rsa.RSAPrivateKey, jwt.algorithms.RSAAlgorithm), (ec.EllipticCurvePrivateKey, jwt.algorithms.ECAlgorithm))
                               if isinstance(k, t)), jwt.algorithms.OKPAlgorithm)
            out.append({**alg.to_jwk(k.public_key(), as_dict=True), "kid": kid, "use": "sig"})
        return out

    def token(self, *, _key=None, _alg="RS256", _head=None, **claims):
        now = int(time.time())
        t = {"iss": self.url, "sub": "s-dev", "aud": HUB, "iat": now, "exp": now + 600, "groups": ["all-staff"], **claims}
        return jwt.encode({k: v for k, v in t.items() if v is not None}, _key or self.keys["k1"], _alg, headers={"kid": "k1", **(_head or {})})

    def approve(self, url, **claims):
        """What the browser and the person do: log in, and come back with a code."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert q["response_type"] == "code" and q["code_challenge_method"] == "S256" and "openid" in q["scope"]
        code = f"code-{len(self.hits)}-{time.time_ns()}"
        self.codes[code] = {"challenge": q["code_challenge"], "redirect_uri": q["redirect_uri"],
                            "token": self.token(**{"aud": q["client_id"], "nonce": q["nonce"], **claims})}
        return code


@pytest.fixture
def idp(monkeypatch):
    i = Issuer()
    monkeypatch.setattr(oidc, "_providers", {})
    yield i
    i.srv.shutdown()


@pytest.fixture
def config(idp, tmp_path, monkeypatch):
    def write(**change):
        raw = {"allow_http_localhost": True, "login": {
            "issuer": idp.url, "person": {"claim": "sub", "map": {"s-dev": "dev", "s-biz": "biz", "s-sec": "sec", "s-gone": "nobody"}},
            "roles": {"claim": "groups", "map": {"all-staff": "employee", "dept-security": "security", "sales": "business"}},
            "web": {"client_id": "adss-web", "client_secret": "vault://oidc/adss-web", "redirect_uris": [BACK]}, "mcp": {"resource": HUB}},
            "workload_issuers": [{"issuer": idp.url}]}
        raw["login"] |= change.pop("login", {})
        (tmp_path / "oidc.yaml").write_text(yaml.safe_dump({**raw, **change}), "utf-8")
        return tmp_path / "oidc.yaml"
    monkeypatch.setenv("ADSS_OIDC", str(write()))
    secretstore.put("oidc/adss-web", "web-secret-0123456789", [oidc.VAULT_AGENT])
    return write


def refused(token, why="."):
    with pytest.raises(oidc.OidcError, match=why):
        oidc.mcp_user(token)


# ---------- tokens of the provider ----------

def test_a_provider_token_is_one_person_of_the_directory(hub, idp, config):
    assert oidc.mcp_user(idp.token()) == people.get("dev")
    refused(idp.token(sub="s-unknown"), "没有对应")
    refused(idp.token(sub="s-gone"), "不在通讯录")
    refused(idp.token(groups=["other"]), "没有确认")
    refused(idp.token(groups=None), "没有确认")
    refused(idp.token(groups=["dept-security"]), "没有确认")  # a group gives no role that the directory does not hold
    refused(idp.token(sub="s-sec"), "没有确认")               # and a directory role without the group is not enough
    assert {e["subject"] for e in Audit().read() if e["event"] == "oidc_denied"} == {"s-unknown", "s-gone", "s-dev", "s-sec"}
    people.deactivate("dev")
    refused(idp.token(), "停用")


def test_every_claim_and_the_signature_are_checked(hub, idp, config):
    now = int(time.time())
    for claims, why in (({"aud": "https://other"}, "网关"), ({"aud": [HUB, "https://other"]}, "网关"), ({"aud": None}, "Missing"), ({"aud": []}, "aud"),
                        ({"iss": "https://evil.example"}, "签发方"), ({"iss": idp.url + "/"}, "签发方"), ({"exp": now - 60, "iat": now - 99}, "Expired"),
                        ({"exp": None}, "Missing"), ({"iat": None}, "Missing"), ({"nbf": now + 300}, "Immature"), ({"exp": now + 90000}, "有效期"),
                        ({"sub": ""}, "sub"), ({"sub": None}, "Missing"), ({"sub": "a\ud800"}, "sub"), ({"sub": "a\nb"}, "sub"), ({"exp": str(now + 60)}, "时间"), ({"exp": float("inf")}, "无效"),
                        ({"events": {"http://schemas.openid.net/event/backchannel-logout": {}}}, "类型")):
        refused(idp.token(**claims), why)
    oidc.mcp_user(idp.token(exp=now - 10, iat=now - 99))  # inside the clock skew
    oidc.mcp_user(idp.token(aud=[HUB]))
    refused(idp.token(_key=RSA[1]), "Signature")
    refused(idp.token(_head={"typ": "logout+jwt"}), "类型")
    refused(idp.token(_head={"crit": ["x"], "x": 1}), "无效")
    refused(idp.token() + "x" * 20000)
    refused(None), refused(""), refused("a.b.c"), refused("." * 9)


def test_only_asymmetric_algorithms(hub, idp, config):
    from cryptography.hazmat.primitives import serialization as ser
    pem = RSA[0].public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
    b64 = lambda d: base64.urlsafe_b64encode(d if isinstance(d, bytes) else json.dumps(d).encode()).rstrip(b"=")
    body = b64(jwt.decode(idp.token(), options={"verify_signature": False}))
    import hmac
    for alg in ("HS256", "none"):  # the public key as a shared secret, and no signature
        signed = b64({"alg": alg, "kid": "k1"}) + b"." + body
        mac = b64(hmac.digest(pem, signed, "sha256")) if alg == "HS256" else b""
        refused((signed + b"." + mac).decode(), "算法")
    refused(idp.token(_alg="PS256"), "算法")  # not in the configured list
    for algs in (["HS256"], ["none"], [], "RS256"):
        with pytest.raises(oidc.OidcError, match="algorithms"):
            oidc.load(config(login={"algorithms": algs}))
    config()
    idp.keys = {"k1": ec.generate_private_key(ec.SECP256R1()), "k2": ed25519.Ed25519PrivateKey.generate()}
    assert oidc.mcp_user(idp.token(_alg="ES256"))["id"] == "dev"
    assert oidc.mcp_user(idp.token(_key=idp.keys["k2"], _alg="EdDSA", _head={"kid": "k2"}))["id"] == "dev"


def test_a_short_rsa_key_is_refused(hub, idp, config):
    idp.keys = {"k1": rsa.generate_private_key(public_exponent=65537, key_size=1024)}
    refused(idp.token(), "太短")


def test_addresses_and_keys_in_the_token_are_ignored(hub, idp, config):
    evil = Issuer()
    evil.keys = {"k1": RSA[1]}
    head = {"jku": f"{evil.url}/keys", "x5u": f"{evil.url}/keys", "jwk": evil.jwks()[0]}
    refused(idp.token(_key=RSA[1], _head=head), "Signature")
    refused(evil.token(), "签发方")
    assert evil.hits == []
    evil.srv.shutdown()


def test_keys_are_cached_and_rotate(hub, idp, config, monkeypatch):
    clock = {"t": 1000.0}
    monkeypatch.setattr(oidc.time, "monotonic", lambda: clock["t"])
    asked = lambda: idp.hits.count("/keys")
    for _ in range(5):
        oidc.mcp_user(idp.token())
    assert asked() == 1
    for i in range(5):  # unknown key names do not make us ask again and again
        refused(idp.token(_head={"kid": f"x{i}"}), "找不到")
    assert asked() == 1
    clock["t"] += oidc.RETRY + 1
    idp.keys = {"k2": RSA[1]}
    new = lambda: idp.token(_key=RSA[1], _head={"kid": "k2"})
    assert oidc.mcp_user(new())["id"] == "dev" and asked() == 2
    refused(idp.token(_key=RSA[0]), "找不到")  # the old key is gone
    clock["t"] += oidc.KEY_TTL + 1
    idp.keys = {}
    refused(new(), "找不到")                    # a removed key does not live longer than the cache
    clock["t"] += oidc.KEY_TTL + 1
    idp.srv.shutdown(), idp.srv.server_close()
    refused(new()), refused(new(), "稍后再试")  # no provider, no login


def test_a_slow_provider_does_not_hold_up_known_keys(hub, idp, config, monkeypatch):
    oidc.mcp_user(idp.token())
    keys = oidc._provider(oidc.load().login)._keys
    asked, go = threading.Event(), threading.Event()
    keys.tried, keys.load = float("-inf"), lambda: (asked.set(), go.wait(10), idp.jwks())[2]
    slow = threading.Thread(target=lambda: refused(idp.token(_head={"kid": "x"}), "找不到"))
    slow.start(), asked.wait(5)
    done = []
    known = threading.Thread(target=lambda: done.append(oidc.mcp_user(idp.token())["id"]))
    known.start(), known.join(3)
    go.set(), slow.join(), known.join()
    assert done == ["dev"] and not known.is_alive()


def test_the_discovery_document_must_fit(hub, idp, config, monkeypatch):
    for change in ({"issuer": "https://evil.example"}, {"jwks_uri": "http://evil.example/keys"}, {"jwks_uri": None}, {"jwks_uri": f"{idp.url}/moved"},
                   {"jwks_uri": "file:///etc/passwd"}):
        monkeypatch.setattr(oidc, "_providers", {})
        idp.change = change
        refused(idp.token())


def test_https_is_required_and_the_certificate_is_checked(hub, tmp_path, config, monkeypatch):
    import datetime
    import ipaddress
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    name, now = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")]), datetime.datetime.now(datetime.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(1)).not_valid_after(now + datetime.timedelta(1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    (tmp_path / "ca.pem").write_bytes(cert.public_bytes(ser.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(tmp_path / "ca.pem", tmp_path / "key.pem")
    i = Issuer(tls)
    config(allow_http_localhost=False, workload_issuers=[], login={"issuer": i.url})
    refused(i.token(), "ConnectError")
    config(allow_http_localhost=False, workload_issuers=[], login={"issuer": i.url, "ca_file": "ca.pem"})
    assert oidc.mcp_user(i.token())["id"] == "dev"
    i.srv.shutdown()


@pytest.mark.parametrize("change,why", [
    ({"allow_http_localhost": False}, "https"), ({"login": {"issuer": "http://login.corp.example"}}, "https"),
    ({"login": {"issuer": "http://localhost@evil.example"}}, "地址"), ({"login": {"roles": {"claim": "groups", "map": {"g": "root"}}}}, "角色"),
    ({"login": {"person": {"claim": "sub", "map": {1001: "dev"}}}}, "文字"), ({"login": {"person": {"claim": "sub", "map": {}, "same_id": True}}}, "一个"),
    ({"login": {"web": {"client_id": "a", "client_secret": "plain-value", "redirect_uris": [BACK]}}}, "vault"), ({"loginn": {}}, "未知"),
    ({"login": {"mcp": {"resource": "https://hub.corp.example"}}}, "路径"), ({"clock_skew": 3600}, "clock_skew"), ({"workload_issuers": 1}, "列表"), ({"login": {"max_lifetime": 10**7}}, "max_lifetime"),
])
def test_unsafe_configurations_are_refused(config, change, why):
    with pytest.raises(oidc.OidcError, match=why):
        oidc.load(config(**change))


def test_example_is_valid():
    cfg = oidc.load(Path(__file__).parent.parent / "examples/oidc.yaml")
    assert cfg.web and cfg.mcp and len(cfg.workloads) == 2


def test_an_email_counts_only_when_the_provider_verified_it(hub, idp, config):
    config(login={"person": {"claim": "email", "map": {"dev@corp.example": "dev"}}})
    refused(idp.token(email="dev@corp.example"), "email"), refused(idp.token(email="dev@corp.example", email_verified="false"), "email")
    assert oidc.mcp_user(idp.token(email="dev@corp.example", email_verified=True))["id"] == "dev"
    config(login={"person": {"claim": "employee_id", "same_id": True}})
    assert oidc.mcp_user(idp.token(employee_id="dev"))["id"] == "dev"
    refused(idp.token(employee_id=["dev"]), "employee_id")


# ---------- browser login ----------

def test_browser_login(hub, idp, config):
    assert oidc.enabled()
    url, state = oidc.begin(BACK)
    assert url.startswith(idp.url + "/auth?") and state in url
    code = idp.approve(url)
    assert oidc.finish(code, state) == people.get("dev")
    with pytest.raises(oidc.OidcError, match="已经用过"):
        oidc.finish(idp.approve(url), state)
    with db(oidc.SCHEMA) as c:  # nothing in the state file lets a reader finish somebody's login
        oidc.begin(BACK)
        assert state not in str([tuple(r) for r in c.execute("SELECT * FROM oidc_logins")])


def test_browser_login_refusals(hub, idp, config, monkeypatch):
    for bad in ("https://evil.example/cb", BACK + "/", BACK + "?x=1", ""):
        with pytest.raises(oidc.OidcError, match="回调"):
            oidc.begin(bad)
    for claims, why in (({"nonce": "other"}, "nonce"), ({"nonce": None}, "nonce"), ({"aud": HUB}, "网页"), ({"aud": ["adss-web", "other"]}, "网页"),
                        ({"azp": "other"}, "网页"), ({"sub": "s-unknown"}, "没有对应"), ({"exp": 5, "iat": 1}, "Expired")):
        url, state = oidc.begin(BACK)
        code = idp.approve(url, **claims)
        with pytest.raises(oidc.OidcError, match=why):
            oidc.finish(code, state)
        with pytest.raises(oidc.OidcError, match="已经用过"):  # a failed login cannot be tried again
            oidc.finish(code, state)
    (url1, state1), (url2, state2) = oidc.begin(BACK), oidc.begin(BACK)
    with pytest.raises(oidc.OidcError, match="400"):  # PKCE: a code from another login does not fit
        oidc.finish(idp.approve(url1), state2)
    for bad in (None, "", "x" * 5000, ["a"]):
        with pytest.raises(oidc.OidcError):
            oidc.finish("code", bad)
        with pytest.raises(oidc.OidcError):
            oidc.finish(bad, state1)
    url, state = oidc.begin(BACK)
    code, now = idp.approve(url), time.time()
    monkeypatch.setattr(oidc.time, "time", lambda: now + oidc.LOGIN_TTL + 5)
    with pytest.raises(oidc.OidcError, match="过期"):
        oidc.finish(code, state)


def test_a_person_who_left_cannot_finish_and_the_secret_comes_from_the_vault(hub, idp, config):
    url, state = oidc.begin(BACK)
    people.deactivate("dev")
    with pytest.raises(oidc.OidcError, match="停用"):
        oidc.finish(idp.approve(url), state)
    secretstore.disable("oidc/adss-web", "test")
    url, state = oidc.begin(BACK)
    with pytest.raises(oidc.OidcError, match="无权|停用"):
        oidc.finish(idp.approve(url, sub="s-biz", groups=["sales"]), state)


def test_unfinished_logins_are_limited(hub, idp, config, monkeypatch):
    monkeypatch.setattr(oidc, "MAX_LOGINS", 3)
    states = [oidc.begin(BACK)[1] for _ in range(6)]
    with db(oidc.SCHEMA) as c:
        left = {r[0] for r in c.execute("SELECT state FROM oidc_logins")}
    assert left == {oidc.sha(s) for s in states[-3:]}


def test_enabled(idp, config, monkeypatch, tmp_path):
    config(login={"web": None})
    assert not oidc.enabled()
    (tmp_path / "oidc.yaml").write_text("login: [", "utf-8")
    assert oidc.enabled()  # broken: the page must refuse, not go back to another login
    with pytest.raises(oidc.OidcError):
        oidc.begin(BACK)
    monkeypatch.delenv("ADSS_OIDC")
    assert not oidc.enabled() and oidc.mcp() is None


# ---------- the shared MCP gateway ----------

async def test_hub_takes_the_login_and_never_forwards_it(hub, idp, config):
    tok = idp.token()
    assert "release.deploy_test" in hub.tools(tok) and "analytics.query" not in hub.tools(tok)
    await hub.call(tok, "claude-code", "release.deploy_test", {"build": "42"})
    headers = json.dumps(hub.sent[-1]["headers"])
    assert tok not in headers and tok.split(".")[2] not in headers
    t = identity.check(hub.sent[-1]["headers"]["Authorization"][7:], "https://release.corp.example", "release:deploy-test")
    assert t["sub"] == "dev" and t["act"]["sub"] == "mcp-hub"
    await hub.call(identity.user_token("dev", audience=mcphub.HUB_AUD), "claude-code", "release.list", {})  # the K12 login still works
    people.deactivate("dev")
    with pytest.raises(mcphub.HubError, match="停用"):
        await hub.call(tok, "claude-code", "release.list", {})


async def test_hub_over_http_answers_401_and_names_the_provider(hub, idp, config, monkeypatch):
    import httpx2
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                                       "clientInfo": {"name": "t", "version": "1"}}}
    accept = {"Accept": "application/json, text/event-stream"}

    async def ask(token=None):
        app = mcphub.build(hub).http_app(path="/mcp")
        async with app.router.lifespan_context(app), httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="https://mcp-hub.corp.example") as c:
            r = await c.post("/mcp", json=init, headers=accept | ({"Authorization": f"Bearer {token}"} if token else {}))
            return r, await c.get("/.well-known/oauth-protected-resource/mcp")
    r, meta = await ask()
    where = "https://mcp-hub.corp.example/.well-known/oauth-protected-resource/mcp"
    assert r.status_code == 401 and f'resource_metadata="{where}"' in r.headers["www-authenticate"] and "groups" in r.headers["www-authenticate"]
    m = meta.json()
    assert m["resource"] == HUB and m["authorization_servers"] == [idp.url] and m["scopes_supported"] == ["openid", "groups"]
    assert (await ask(idp.token(aud="other")))[0].status_code == 401
    assert (await ask(idp.token()))[0].status_code == 200
    monkeypatch.delenv("ADSS_OIDC")  # without a provider: no metadata, but a login is still needed
    r, meta = await ask()
    assert r.status_code == 401 and meta.status_code == 404
    assert (await ask(identity.user_token("dev", audience=mcphub.HUB_AUD)))[0].status_code == 200


# ---------- workloads ----------

SUBJECT = "system:serviceaccount:agents:coder"
AUD = "https://api.corp.example"


@pytest.fixture
def coder(hub, idp, config):
    aid = assets.add({**CARD, "name": "coder"})
    assets.approve(aid, "sec")
    people.add("own", "own", "employee", "010-1", "correct horse battery")
    assert identity.create("coder", aid, "own", {AUD: ["read"]}, "service", secretless=True) == ""
    identity.bind("coder", idp.url, "adss-identity", SUBJECT, "sec")
    return lambda **claims: idp.token(**{"sub": SUBJECT, "aud": ["adss-identity"], "groups": None, **claims})


def test_a_workload_token_replaces_the_client_secret(coder, idp):
    t = identity.check(identity.issue("coder", coder(), AUD, ["read"]), AUD, "read")
    assert t["sub"] == "coder"
    assert [e["login"] for e in Audit().read() if e["event"] == "token_issued"] == [f"workload:{SUBJECT}"]
    now = int(time.time())
    for bad in (coder(sub=SUBJECT + "2"), coder(sub="system:serviceaccount:agents:*"), coder(aud="other"), coder(aud=["adss-identity", "other"]),
                coder(iss="https://evil.example"), coder(exp=now + 90000), coder(exp=now - 60, iat=now - 90), coder(_key=RSA[1]),
                "", "-", identity.NO_SECRET, "a.b.c", None):
        with pytest.raises(identity.IdentityError):
            identity.issue("coder", bad, AUD, ["read"])
    with pytest.raises(identity.IdentityError, match="范围"):
        identity.issue("coder", coder(), AUD, ["write"])
    with pytest.raises(identity.IdentityError, match="没有绑定"):  # one workload is one agent
        identity.issue("mcp-hub", coder(), "https://release.corp.example", ["release:read"], subject_token=identity.user_token("dev"))


def test_kill_departure_and_revoke_stop_a_workload(coder, idp):
    tok = identity.issue("coder", coder(), AUD, ["read"])
    gate.State().kill("coder", "test")
    with pytest.raises(identity.IdentityError, match="紧急停止"):
        identity.issue("coder", coder(), AUD, ["read"])
    gate.State().resume("coder")
    identity.issue("coder", coder(), AUD, ["read"])
    identity.revoke_agent("coder", "test")
    for f in (lambda: identity.issue("coder", coder(), AUD, ["read"]), lambda: identity.check(tok, AUD)):
        with pytest.raises(identity.IdentityError):
            f()
    assert identity.restore("coder", "sec") == ""  # still no secret, and the workload must be bound again
    with pytest.raises(identity.IdentityError, match="没有绑定"):
        identity.issue("coder", coder(), AUD, ["read"])
    identity.bind("coder", idp.url, "adss-identity", SUBJECT, "sec")
    identity.issue("coder", coder(), AUD, ["read"])
    people.deactivate("own")
    with db(people.SCHEMA) as c:
        c.execute("UPDATE people_left SET at=at-200000")
    with pytest.raises(identity.IdentityError, match="负责人已离开"):
        identity.issue("coder", coder(), AUD, ["read"])


def test_an_agent_stopped_while_the_issuer_answers_gets_nothing(coder, monkeypatch):
    real = oidc.workload
    monkeypatch.setattr(oidc, "workload", lambda t: (real(t), gate.State().kill("coder", "test"))[0])
    with pytest.raises(identity.IdentityError, match="紧急停止"):
        identity.issue("coder", coder(), AUD, ["read"])


def test_serve_reads_the_token_file_each_time_and_uses_the_published_path(hub, idp, config, person, monkeypatch, tmp_path):
    started = {}
    monkeypatch.setattr(mcphub, "build", lambda h: type("S", (), {"run": lambda self, **kw: started.update(kw, hub=h)})())
    (tmp_path / "token").write_text("one\n")
    assert person("mcphub", "serve", str(mcphub_example), "--token-file", str(tmp_path / "token"))[0] == 0
    assert started["path"] == "/mcp" and started["hub"].secret() == "one"
    (tmp_path / "token").write_text("two\n")
    assert started["hub"].secret() == "two"


def test_binding_rules(coder, idp, config, hub):
    for args, why in ((("mcp-hub", idp.url, "adss-identity", SUBJECT, "sec"), "已经绑定到 coder"), (("coder", "https://x.example", "a", "b", "sec"), "workload_issuers"),
                      (("coder", idp.url, "a", "repo:*", "sec"), "通配"), (("coder", idp.url, "", "b", "sec"), "完整"), (("coder", idp.url, idp.url, "b", "sec"), "专用"),
                      (("coder", idp.url, "a", "b", "dev"), "安全人员"), (("nobody", idp.url, "a", "b", "sec"), "不存在")):
        with pytest.raises(ValueError, match=why):
            identity.bind(*args)
    assert len(identity.workloads()) == 1
    identity.bind("mcp-hub", idp.url, "adss-identity", "hub", "sec", drop_secret=True)
    login = identity.user_token("dev", audience=mcphub.HUB_AUD)
    with pytest.raises(mcphub.HubError, match="客户端凭证错误"):
        hub.credentials(people.get("dev"), login, "release.list")
    hub.secret = lambda: idp.token(sub="hub", aud="adss-identity")  # read for every call, so a renewed file works
    assert hub.credentials(people.get("dev"), login, "release.list")[0]["Authorization"]
    hub.secret = lambda: open("/nonexistent").read()
    with pytest.raises(mcphub.HubError, match="凭证"):
        hub.credentials(people.get("dev"), login, "release.list")
    assert identity.unbind("coder", "sec") == 1
    with pytest.raises(identity.IdentityError, match="没有绑定"):
        identity.issue("coder", coder(), AUD, ["read"])
    config(workload_issuers=[])  # the login provider is not a provider of workloads
    with pytest.raises(identity.IdentityError, match="登记"):
        identity.issue("coder", coder(), AUD, ["read"])


def test_keys_of_a_cluster_from_a_file(coder, idp, config, tmp_path):
    (tmp_path / "jwks.json").write_text(json.dumps({"keys": idp.jwks()}))
    config(workload_issuers=[{"issuer": idp.url, "jwks_file": "jwks.json"}])
    idp.hits.clear()
    assert identity.issue("coder", coder(), AUD, ["read"]) and idp.hits == []


def test_commands(coder, idp, config, person, monkeypatch):
    monkeypatch.setattr(people, "login", lambda pid: people.get(pid))
    assert person("id", "workloads")[1].count(SUBJECT) == 1
    aid = assets.listing()[0]["id"]
    assert "没有客户端凭证" in person("id", "create", "bot", "--asset", aid, "--owner", "own", "--grant", f"{AUD}=read", "--no-secret")[1]
    assert "已绑定" in person("id", "bind", "bot", "--issuer", idp.url, "--audience", "adss-identity", "--subject", "bot", "--by", "sec")[1]
    assert "已删除 1" in person("id", "unbind", "bot", "--by", "sec")[1]
    code, out = person("oidc", "check")
    assert code == 2 and "nobody 不在通讯录" in out and "1 个问题" in out
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(coder() + "\n"))
    assert "agent=coder" in person("oidc", "whoami", tty=False)[1]
