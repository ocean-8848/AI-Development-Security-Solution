"""K12 the company's own identity provider (OIDC): people log in with it, and agents prove who they are with the token of their platform.

Trust comes from the configuration only: the issuer, the keys of that issuer, the audience, and which subject is which person. A token
can name addresses and keys (`jku`, `x5u`, `jwk`); nothing here reads them. The role is confirmed twice: the provider's groups must map
to the role that the directory of people holds, so a mistake on one side gives nobody more rights.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote_plus, urlencode, urlsplit

import jwt
import yaml

from human_approval import reviewers
from inspection_runtime import config_files
from inspection_runtime.data_types import home, printable
from inspection_runtime.state_store import db, emit, sha
from inspection_runtime.tool_links import MissingTool
from .other_tools import vault

ASYMMETRIC = {"RS256": "RSA", "RS384": "RSA", "RS512": "RSA", "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
              "ES256": "EC", "ES384": "EC", "ES512": "EC", "EdDSA": "OKP"}
VAULT_AGENT = "company-login"  # who may lease the client secret of the web login
KEY_TTL = 600                 # seconds; a key that the provider removed works no longer than this
SECRET = re.compile(r"vault://([A-Za-z0-9_./-]+)")  # as in credential-management, which this module needs only for a login that has a client secret
RETRY = 10                    # at most one request to the provider in this time for keys that are not in the cache
MAX_BYTES = 1 << 20
MAX_TOKEN = 16384
LOGIN_TTL = 600
MAX_LOGINS = 10_000           # anyone can start a login; the oldest unfinished ones go first
SCHEMA = """CREATE TABLE IF NOT EXISTS company_logins(state TEXT PRIMARY KEY, nonce TEXT, verifier TEXT, redirect_uri TEXT, at REAL);"""


class OidcError(ValueError):
    pass


class CannotCheck(OidcError):
    """Our configuration or the provider is broken. That is a refusal too, but it says nothing about the token."""


# ---------- configuration ----------

@dataclass(frozen=True)
class Source:
    """One issuer, and how to get its keys."""
    issuer: str
    ca_file: str = ""
    jwks_uri: str = ""                    # instead of discovery
    jwks_file: str = ""                   # for a cluster that this host cannot reach: a copy of its public keys
    algorithms: tuple = ("RS256", "ES256", "EdDSA")
    max_lifetime: int = 3600              # a token that lives longer is a long-lived secret (IAM-05)
    skew: int = 30
    local: bool = False                   # http to this machine, for tests


@dataclass
class Config:
    login: Source | None = None
    person: dict = field(default_factory=dict)
    roles: dict = field(default_factory=dict)
    web: dict = field(default_factory=dict)
    mcp: dict = field(default_factory=dict)
    gateway: dict = field(default_factory=dict)  # gateway_login.py
    workloads: dict[str, Source] = field(default_factory=dict)


def path() -> Path:
    return Path(os.environ.get("COMPANY_LOGIN") or home() / "company-login.yaml")


def _present() -> bool:
    return bool(os.environ.get("COMPANY_LOGIN")) or path().exists()


def _local(url: str) -> bool:
    return urlsplit(url).hostname in ("localhost", "127.0.0.1", "::1")


def _url(url, what: str, local: bool, query: bool = False) -> str:
    try:
        p = urlsplit(url)
        p.port
        ok = url.isascii() and url.isprintable() and " " not in url and p.hostname and not p.username and p.password is None and "#" not in url
    except (AttributeError, TypeError, ValueError):
        ok = False
    if not ok or ("?" in url and not query):
        raise OidcError(f"{what} 不是有效的地址")
    if p.scheme != "https" and not (local and p.scheme == "http" and _local(url)):
        raise OidcError(f"{what} 必须是 https")
    return url


def _fields(raw, allowed: str, what: str) -> dict:
    if not isinstance(raw, dict):
        raise OidcError(f"{what} 必须是映射")
    if unknown := {str(k) for k in raw} - set(allowed.split()):
        raise OidcError(f"{what} 中有未知的字段：{printable('、'.join(sorted(unknown)))}")
    return raw


def _texts(v, what: str) -> list[str]:
    if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v):
        raise OidcError(f"{what} 必须是非空的文字列表")
    return v


def _number(v, what: str, top: int) -> int:
    if type(v) is not int or not 0 <= v <= top:
        raise OidcError(f"{what} 必须是 0–{top} 的整数")
    return v


def _mapping(raw, what: str) -> dict:
    m = raw.get("map")
    if not isinstance(raw.get("claim"), str) or not isinstance(m, dict) or not all(isinstance(x, str) and x for kv in m.items() for x in kv):
        raise OidcError(f"{what} 需要 claim 和 map，map 的两边都是文字（数字要加引号）")
    return m


_SOURCE = "issuer ca_file jwks_uri jwks_file algorithms max_lifetime"


def _source(raw: dict, what: str, base: Path, local: bool, skew: int) -> Source:
    algs = tuple(_texts(raw.get("algorithms", list(Source.algorithms)), f"{what}.algorithms"))
    if bad := set(algs) - set(ASYMMETRIC):
        raise OidcError(f"{what}.algorithms 只能是非对称算法，不能是 {printable('、'.join(sorted(bad)))}")
    files = {k: str(base / str(raw[k])) if raw.get(k) else "" for k in ("ca_file", "jwks_file")}
    return Source(_url(raw.get("issuer"), f"{what}.issuer", local), files["ca_file"],
                  _url(raw["jwks_uri"], f"{what}.jwks_uri", local, True) if raw.get("jwks_uri") else "", files["jwks_file"], algs,
                  _number(raw.get("max_lifetime", 3600), f"{what}.max_lifetime", 86400), skew, local)


_loaded: dict[Path, tuple] = {}


def load(file: Path | None = None) -> Config:
    """Read again when the file has changed. The result is shared: do not change it."""
    file = Path(file or path())
    try:
        st = file.stat()
        seen = (st.st_mtime_ns, st.st_size, st.st_ino)
        if (old := _loaded.get(file)) and old[0] == seen:
            return old[1]
        cfg = _parse(file)
    except yaml.YAMLError as e:
        raise OidcError(config_files.broken(e, file)) from e
    except (OSError, UnicodeError) as e:
        raise OidcError(f"读不出公司登录的配置 {file}：{type(e).__name__}") from e
    _loaded[file] = seen, cfg
    return cfg


def _parse(file: Path) -> Config:
    raw = _fields(yaml.safe_load(file.read_text("utf-8")), "allow_http_localhost clock_skew login workload_issuers", "配置")
    local, skew = raw.get("allow_http_localhost", False), _number(raw.get("clock_skew", 30), "clock_skew", 120)
    if not isinstance(local, bool):
        raise OidcError("allow_http_localhost 必须是 true 或 false")
    cfg = Config()
    if raw.get("login") is not None:
        login = _fields(raw["login"], f"{_SOURCE} person roles web mcp gateway", "login")
        cfg.login = _source(login, "login", file.parent, local, skew)
        cfg.person = _fields(login.get("person"), "claim map same_id", "login.person")
        if cfg.person.get("same_id") is not True or "map" in cfg.person:
            _mapping(cfg.person, "login.person")
            if "same_id" in cfg.person:
                raise OidcError("login.person 的 map 和 same_id 只能写一个")
        elif not isinstance(cfg.person.get("claim"), str):
            raise OidcError("login.person 需要 claim")
        cfg.roles = _fields(login.get("roles"), "claim map", "login.roles")
        if bad := set(_mapping(cfg.roles, "login.roles").values()) - reviewers.ROLES:
            raise OidcError(f"未知的角色：{printable('、'.join(sorted(bad)))}")
        if login.get("web") is not None:
            w = cfg.web = _fields(login["web"], "client_id client_secret redirect_uris scopes", "login.web")
            if not isinstance(w.get("client_id"), str) or not w["client_id"]:
                raise OidcError("login.web 需要 client_id")
            if w.get("client_secret") is not None and not SECRET.fullmatch(str(w["client_secret"])):
                raise OidcError("login.web.client_secret 必须是 vault:// 引用，不能写真实的值")
            for u in _texts(w.get("redirect_uris"), "login.web.redirect_uris"):
                _url(u, "login.web.redirect_uris", local)
            if "openid" not in _texts(w.setdefault("scopes", ["openid", "groups"]), "login.web.scopes"):
                raise OidcError("login.web.scopes 必须包含 openid")
        if login.get("mcp") is not None:
            m = cfg.mcp = _fields(login["mcp"], "resource audiences scopes", "login.mcp")
            if not urlsplit(_url(m.get("resource"), "login.mcp.resource", local)).path.strip("/"):
                raise OidcError("login.mcp.resource 要写到网关的路径，例如 https://mcp-hub.corp.example/mcp")
            _texts(m.setdefault("audiences", [m["resource"]]), "login.mcp.audiences")
            _texts(m.setdefault("scopes", ["openid", "groups"]), "login.mcp.scopes")
        if login.get("gateway") is not None:
            cfg.gateway = _fields(login["gateway"], "client_id", "login.gateway")
            if not _text(cfg.gateway.get("client_id")):
                raise OidcError("login.gateway 需要 client_id")
    if not isinstance(raw.get("workload_issuers") or [], list):
        raise OidcError("workload_issuers 必须是列表")
    for i, w in enumerate(raw.get("workload_issuers") or []):
        s = _source(_fields(w, _SOURCE, f"workload_issuers[{i}]"), f"workload_issuers[{i}]", file.parent, local, skew)
        if s.issuer in cfg.workloads:
            raise OidcError(f"workload_issuers 中 {s.issuer} 写了两次")
        cfg.workloads[s.issuer] = s
    return cfg


# ---------- the provider ----------

def _http(src: Source, url: str, what: str, form: dict | None = None, headers: dict | None = None) -> dict:
    """One JSON answer. No redirect, no large or slow answer."""
    import httpx2
    _url(url, what, src.local, True)
    try:
        tls = ssl.create_default_context(cafile=src.ca_file) if src.ca_file else True
        end = time.monotonic() + 20
        with httpx2.Client(verify=tls, trust_env=not _local(url), follow_redirects=False, timeout=10) as c, \
                c.stream("POST" if form else "GET", url, data=form, headers={"Accept": "application/json", **(headers or {})}) as r:
            body = b""
            for part in r.iter_bytes():
                body += part
                if len(body) > MAX_BYTES or time.monotonic() > end:
                    raise OidcError(f"{what} 的回答太大或太慢")
            if r.status_code != 200:
                raise OidcError(f"{what} 返回 {r.status_code}")
        out = json.loads(body)
    except (httpx2.HTTPError, httpx2.InvalidURL, OSError, ValueError, RecursionError) as e:
        raise e if isinstance(e, OidcError) else OidcError(f"{what} 失败：{type(e).__name__}") from e
    if not isinstance(out, dict):
        raise OidcError(f"{what} 的回答不是 JSON 对象")
    return out


class _Cached:
    """One value from the provider. A value that is too old is not used, and nobody can make us ask more than once in RETRY seconds."""

    def __init__(self, load):
        self.load, self.lock = load, threading.Lock()
        self.value, self.at, self.tried = None, float("-inf"), float("-inf")

    def get(self, enough=lambda v: True):
        value, now = self.value, time.monotonic()
        if now - self.at < KEY_TTL and enough(value):  # without the lock: a slow answer for one unknown key does not hold up the others
            return value
        with self.lock:
            now = time.monotonic()
            fresh = now - self.at < KEY_TTL
            if fresh and enough(self.value):
                return self.value
            if now - self.tried < RETRY:
                if fresh:
                    return self.value
                raise CannotCheck("身份提供方刚才没有回答，请稍后再试")
            self.tried = now
            try:
                self.value = self.load()
            except OidcError as e:
                raise CannotCheck(str(e)) from e
            self.at = now
            return self.value


class Provider:
    def __init__(self, src: Source):
        self.src, self.meta, self._keys = src, _Cached(self._discover), _Cached(self._jwks)

    def _discover(self) -> dict:
        m = _http(self.src, self.src.issuer.rstrip("/") + "/.well-known/openid-configuration", "身份提供方的发现文档")
        if m.get("issuer") != self.src.issuer:
            raise OidcError("发现文档中的 issuer 和配置不同")
        return m

    def endpoint(self, name: str) -> str:
        return _url(self.meta.get().get(name), f"发现文档中的 {name}", self.src.local, True)

    def _jwks(self) -> list[dict]:
        if self.src.jwks_file:
            try:
                doc = json.loads(Path(self.src.jwks_file).read_text("utf-8"))
            except (OSError, ValueError) as e:
                raise OidcError(f"读不出 jwks_file：{type(e).__name__}") from e
        else:
            doc = _http(self.src, self.src.jwks_uri or self.endpoint("jwks_uri"), "身份提供方的公钥")
        keys = doc.get("keys") if isinstance(doc, dict) else None
        if not isinstance(keys, list):
            raise OidcError("公钥文档中没有 keys")
        return [k for k in keys if isinstance(k, dict) and k.get("use", "sig") == "sig"]

    def key(self, kid: str | None, alg: str):
        def fits(k):
            return k.get("kty") == ASYMMETRIC[alg] and k.get("alg", alg) == alg and (kid is None or k.get("kid") == kid)
        found = [k for k in self._keys.get(lambda keys: any(map(fits, keys))) if fits(k)]
        if len(found) != 1:  # without a kid, only a provider with a single key is clear
            raise OidcError("找不到签发令牌的公钥")
        key = jwt.PyJWK(found[0], alg).key
        if ASYMMETRIC[alg] == "RSA" and key.key_size < 2048:
            raise OidcError("签发令牌的 RSA 公钥太短")
        return key


_providers: dict[Source, Provider] = {}


def _provider(src: Source) -> Provider:
    return _providers.setdefault(src, Provider(src))


# ---------- tokens ----------

def issuer_of(token) -> str | None:
    """What the token says, not checked. Only to choose which check applies."""
    try:
        iss = jwt.decode(token, options={"verify_signature": False}).get("iss") if len(token) <= MAX_TOKEN else None
        return iss if isinstance(iss, str) else None
    except Exception:  # whatever a token does to the parser, it has no issuer
        return None


def _text(x) -> bool:
    return isinstance(x, str) and x != "" and x.isprintable()


def _decode(src: Source, token, types: tuple) -> dict:
    """Signature, issuer and times. The caller checks the audience, which `aud` here gives as a list."""
    if issuer_of(token) != src.issuer:
        raise OidcError("令牌无效：签发方不对")
    try:
        head = jwt.get_unverified_header(token)
        alg, kid = head.get("alg"), head.get("kid")
        if alg not in src.algorithms or alg not in ASYMMETRIC or not isinstance(kid, (str, type(None))):
            raise OidcError("令牌无效：不接受的算法或头部")
        if str(head.get("typ", "JWT")).lower().removeprefix("application/") not in types:
            raise OidcError("令牌无效：类型不对")
        t = jwt.decode(token, _provider(src).key(kid, alg), [alg], issuer=src.issuer, leeway=src.skew,
                       options={"require": ["exp", "iat", "iss", "sub", "aud"], "verify_aud": False})
        if not all(type(t[k]) in (int, float) for k in ("exp", "iat")):
            raise OidcError("令牌无效：时间不对")
        aud = [t["aud"]] if isinstance(t["aud"], str) else t["aud"]
        if not isinstance(aud, list) or not aud or not all(map(_text, (t["sub"], *aud))):
            raise OidcError("令牌无效：aud 或 sub 不对")
        if "events" in t:  # a logout token has the same issuer, audience and subject
            raise OidcError("令牌无效：类型不对")
        return {**t, "aud": aud}
    except OidcError:
        raise
    except Exception as e:  # the parser gets text from anyone: every surprise is a refusal
        raise OidcError(f"令牌无效：{type(e).__name__}") from e


def _short(src: Source, t: dict) -> None:
    if t["exp"] - t["iat"] > src.max_lifetime:
        raise OidcError(f"令牌有效期 {int(t['exp'] - t['iat'])} 秒，超过 max_lifetime {src.max_lifetime} 秒（IAM-05）")


def _person(cfg: Config, t: dict) -> dict:
    """The person in our directory, or a refusal. The groups must confirm the role that the directory holds."""
    def refuse(why: str):
        emit("company_login_denied", "identity", issuer=cfg.login.issuer, subject=printable(t["sub"], 120), reason=why)
        raise OidcError(why)
    claim = cfg.person["claim"]
    value = t.get(claim)
    if not _text(value) or (claim == "email" and t.get("email_verified") is not True):
        refuse(f"令牌中没有可用的 {printable(claim, 40)}")
    pid = value if cfg.person.get("same_id") else cfg.person["map"].get(value)
    if pid is None:
        refuse("这个账号没有对应的人员")
    try:
        who = reviewers.get(pid)
    except reviewers.PeopleError as e:
        refuse(str(e))
    groups = t.get(cfg.roles["claim"])
    groups = [groups] if isinstance(groups, str) else groups if isinstance(groups, list) else []
    if who["role"] not in {cfg.roles["map"].get(g) for g in groups if isinstance(g, str)}:
        refuse(f"身份提供方的组没有确认 {who['id']} 的角色 {who['role']}")
    return who


def mcp() -> dict | None:
    """What the shared MCP gateway publishes about itself: {resource, issuer, scopes}. None when it takes no provider tokens."""
    if not _present() or not (cfg := load()).mcp:
        return None
    return {"resource": cfg.mcp["resource"], "issuer": cfg.login.issuer, "scopes": cfg.mcp["scopes"]}


def mcp_user(token) -> dict:
    """The person behind a token that the provider issued for the MCP gateway, and for nobody else (IAM-06)."""
    if not _present() or not (cfg := load()).mcp:
        raise OidcError("没有配置公司的身份提供方")
    t = _decode(cfg.login, token, ("jwt", "at+jwt"))
    if not set(t["aud"]) <= set(cfg.mcp["audiences"]):  # another service in `aud` could use the token here too
        raise OidcError("令牌无效：不是只签发给这个网关的")
    _short(cfg.login, t)
    return _person(cfg, t)


def _only_for(t: dict, client_id: str) -> None:
    if t["aud"] != [client_id] or t.get("azp", client_id) != client_id:
        raise OidcError("令牌无效：不是只签发给 AI 网关的")


def gateway_user(token) -> dict:
    """The person behind an ID token that the provider issued for the AI gateway, and for nobody else. gateway_login.py also asks whether this person is stopped."""
    try:
        cfg = load() if _present() else Config()
    except OidcError as e:
        raise CannotCheck(str(e)) from e
    if not cfg.gateway:
        raise CannotCheck("没有配置 AI 网关的登录：login.gateway")
    t = _decode(cfg.login, token, ("jwt",))
    _only_for(t, cfg.gateway["client_id"])
    _short(cfg.login, t)
    return _person(cfg, t)


def workload(token) -> dict:
    """Which workload holds this token: {issuer, audience, subject}. agent_identities decides which agent that is."""
    src = load().workloads.get(issuer_of(token) or "") if _present() else None
    if not src:
        raise OidcError("令牌无效：不是登记的工作负载签发方")
    t = _decode(src, token, ("jwt", "at+jwt"))
    if len(t["aud"]) != 1:
        raise OidcError("令牌无效：工作负载令牌只能有一个 aud")
    _short(src, t)
    return {"issuer": src.issuer, "audience": t["aud"][0], "subject": t["sub"]}


# ---------- browser login ----------

def enabled() -> bool:
    """Is a login for our web pages configured? A configuration that cannot be read counts as yes: begin() then refuses, and the
    page does not fall back to something else."""
    try:
        return _present() and bool(load().web)
    except OidcError:
        return True


def _web() -> Config:
    if not _present() or not (cfg := load()).web:
        raise OidcError("没有配置网页登录")
    return cfg


def begin(redirect_uri: str) -> tuple[str, str]:
    """Start a login: (address at the provider, state). The caller puts `state` in a cookie (HttpOnly, Secure, SameSite=Lax). When the
    browser comes back, the caller first compares the cookie with the `state` in the address, in constant time, and refuses when they
    differ. Without that, an attacker can send a victim a link that logs the victim in as the attacker."""
    cfg = _web()
    if redirect_uri not in cfg.web["redirect_uris"]:
        raise OidcError("回调地址没有登记在 login.web.redirect_uris 中")
    p = _provider(cfg.login)
    url = p.endpoint("authorization_endpoint")
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    now = time.time()
    with db(SCHEMA) as c:
        c.execute("DELETE FROM company_logins WHERE at<?", (now - LOGIN_TTL,))
        c.execute("DELETE FROM company_logins WHERE state IN (SELECT state FROM company_logins ORDER BY at DESC LIMIT -1 OFFSET ?)", (MAX_LOGINS - 1,))
        c.execute("INSERT INTO company_logins VALUES(?,?,?,?,?)", (sha(state), nonce, verifier, redirect_uri, now))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urlencode({"response_type": "code", "client_id": cfg.web["client_id"], "redirect_uri": redirect_uri, "scope": " ".join(cfg.web["scopes"]),
                       "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"})
    return f"{url}{'&' if '?' in url else '?'}{query}", state


def finish(code: str, state: str) -> dict:
    """End a login. Returns the person as reviewers.get() does. `state` works once, also when the login fails. The caller has already
    compared `state` with the cookie of this browser, see begin()."""
    try:
        return _finish(code, state)
    except (ValueError, MissingTool) as e:  # also a person who left, and a secret that the vault does not give
        raise e if isinstance(e, OidcError) else OidcError(str(e)) from e


def _finish(code: str, state: str) -> dict:
    if not all(isinstance(x, str) and 0 < len(x) <= 4096 for x in (code, state)):
        raise OidcError("登录请求无效")
    with db(SCHEMA) as c:
        r = c.execute("DELETE FROM company_logins WHERE state=? RETURNING *", (sha(state),)).fetchone()
    if not r or not 0 <= time.time() - r["at"] <= LOGIN_TTL:
        raise OidcError("登录已过期，或已经用过，请重新登录")
    cfg = _web()
    p, cid = _provider(cfg.login), cfg.web["client_id"]
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": r["redirect_uri"], "code_verifier": r["verifier"]}
    headers = {}
    if ref := cfg.web.get("client_secret"):
        _, secret = vault().lease(ref.removeprefix("vault://"), VAULT_AGENT, ttl=60)
        ways = p.meta.get().get("token_endpoint_auth_methods_supported")
        if isinstance(ways, list) and "client_secret_basic" not in ways:
            form |= {"client_id": cid, "client_secret": secret}
        else:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{quote_plus(cid)}:{quote_plus(secret)}".encode()).decode()
    else:
        form["client_id"] = cid
    t = _decode(cfg.login, _http(cfg.login, p.endpoint("token_endpoint"), "换取登录令牌", form, headers).get("id_token"), ("jwt",))
    if t["aud"] != [cid] or t.get("azp", cid) != cid:
        raise OidcError("令牌无效：不是签发给这个网页的")
    if not isinstance(t.get("nonce"), str) or not secrets.compare_digest(t["nonce"].encode("utf-8", "surrogatepass"), r["nonce"].encode()):
        raise OidcError("令牌无效：nonce 不对")
    who = _person(cfg, t)
    emit("company_login", "identity", user=who["id"], issuer=cfg.login.issuer)
    return who


# ---------- login on the computer of an employee, see gateway_login.py ----------

def public_source(issuer: str) -> Source:
    """The provider that somebody named on the command line. There is no configuration on that computer."""
    try:
        local = _local(issuer)
    except ValueError as e:
        raise OidcError("--issuer 不是有效的地址") from e
    return Source(_url(issuer, "--issuer", local), local=local)


def redeem(src: Source, client_id: str, nonce: str, form: dict) -> tuple[str, float]:
    """Change the code of a public client for its ID token: (token, end)."""
    token = _http(src, _provider(src).endpoint("token_endpoint"), "换取登录令牌", {**form, "client_id": client_id}).get("id_token")
    t = _decode(src, token, ("jwt",))
    _only_for(t, client_id)
    if not isinstance(t.get("nonce"), str) or not secrets.compare_digest(t["nonce"].encode("utf-8", "surrogatepass"), nonce.encode()):
        raise OidcError("令牌无效：nonce 不对")
    _short(src, t)
    return token, t["exp"]


# ---------- the check of the configuration ----------

def check(file: Path | None = None) -> list[str]:
    """Problems that would make a login fail: the providers, and people and roles that do not fit the directory."""
    cfg, out = load(file), []
    for src in [*([cfg.login] if cfg.login else []), *cfg.workloads.values()]:
        p = _provider(src)
        try:
            if not any(k.get("kty") in {ASYMMETRIC[a] for a in src.algorithms} for k in p._keys.get()):
                out.append(f"{src.issuer}：没有能用的公钥")
            if src is cfg.login and (cfg.web or cfg.mcp or cfg.gateway) and "S256" not in (p.meta.get().get("code_challenge_methods_supported") or []):
                out.append(f"{src.issuer}：没有声明支持 PKCE S256，MCP 客户端会拒绝登录")
        except OidcError as e:
            out.append(f"{src.issuer}：{e}")
    active = {p["id"]: p["role"] for p in reviewers.listing() if p["active"]}
    for pid in sorted(set(cfg.person.get("map", {}).values())):
        if pid not in active:
            out.append(f"{printable(pid, 60)} 不在通讯录中，或已停用")
        elif active[pid] not in cfg.roles["map"].values():
            out.append(f"{printable(pid, 60)} 的角色 {active[pid]} 没有对应的组")
    return out
