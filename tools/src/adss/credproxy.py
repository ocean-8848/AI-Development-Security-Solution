"""K15 credential proxy, with keys from K11: an agent calls an API or a Git server without ever holding the real secret.

The agent calls http://127.0.0.1:<port>/<service>/... with a short K12 token. The proxy checks the token, matches agent, method, path and query
against rules (default deny), takes the secret from the vault, and sends the request over HTTPS to the one host written for this service.
It is a reverse proxy: it opens no TLS and needs no extra root certificate on the side of the agent.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import socket
import sqlite3
import ssl
import stat
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote_to_bytes, urlencode, urljoin, urlsplit

import yaml

from . import egress, guard, identity, secretstore
from .models import printable
from .store import emit

AUDIENCE = "adss-cred-proxy"      # audience of the caller's token, and the name in the allow list of a vault entry
MIN_SECRET = 8                    # a shorter value cannot be masked in an answer without damage to normal text
AUTH_WINDOW, AUTH_LIMIT = 60.0, 20  # failed logins written to the log in a minute
# Only these request headers go on. A client's own credentials, cookies, X-Forwarded-* and method overrides are dropped with everything else.
FORWARD = {"accept", "accept-language", "content-type", "content-encoding", "user-agent", "if-match", "if-none-match", "if-modified-since",
           "if-unmodified-since", "git-protocol"}
_NEVER = re.compile(r"(?i)auth|cookie|token|secret|api-?key$|^host$|^forwarded|^x-forwarded|^x-real-ip|override|^x-adss-|^proxy|^connection$|^keep-alive$|"
                    r"^te$|^trailer$|^transfer-encoding$|^upgrade$|^content-length$|^accept-encoding$|^expect$|^range$|^if-range$|^x-original|^x-rewrite")
# Not passed back: framing of the other connection, new credentials, and headers that would let a web page read the answer.
_DROP_BACK = re.compile(r"(?i)^(connection|keep-alive|proxy-.*|te|trailer|transfer-encoding|upgrade|set-cookie2?|www-authenticate|authentication-info|"
                        r"access-control-.*|alt-svc|refresh|content-encoding|strict-transport-security|clear-site-data)$")
_HEADER = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
_RAW_PATH = re.compile(rb"/(?:[A-Za-z0-9._~!$&'()*+,=:@/-]|%[0-9A-Fa-f]{2})*")
_RAW_QUERY = re.compile(rb"(?:[A-Za-z0-9._~!$'()*+,=:@/?&\[\]-]|%[0-9A-Fa-f]{2})*")  # no ";": some servers split parameters there


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


# ---------- policy ----------

@dataclass
class Rule:
    methods: frozenset[str]
    path: tuple[str, ...]                    # segments. "*" is one segment; "**", only at the end, is one or more
    query: dict[str, frozenset[str] | None]  # allowed parameters. None: any value

    def path_ok(self, method: str, segs: list[str]) -> bool:
        head = self.path[:-1] if self.path[-1] == "**" else self.path
        if method not in self.methods or len(segs) < len(head) or (len(segs) > len(head)) != (head != self.path):
            return False
        return all(s == p or (p == "*" and s != "") for p, s in zip(head, segs)) and (head == self.path or segs[len(head)] != "")

    def query_problem(self, query: list[tuple[str, str]]) -> str | None:
        return next((k for k, v in query if k not in self.query or (self.query[k] is not None and v not in self.query[k])), None)


@dataclass
class Service:
    name: str
    host: str
    port: int
    secret: str                      # vault entry
    auth: str                        # bearer, basic or header
    header: str = "authorization"
    prefix: str = ""                 # header: text before the value. basic: the user name
    agents: dict[str, list[Rule]] = field(default_factory=dict)
    forward: set[str] = field(default_factory=set)
    private: bool = False            # an internal host may resolve to a private address
    ca_file: str = ""
    max_up_mb: float = 50
    max_down_mb: float = 500
    idle_timeout: float = 60         # seconds without a byte
    timeout: float = 600             # seconds for one whole request

    def __post_init__(self):
        self.tls = ssl.create_default_context(cafile=self.ca_file or None)

    @property
    def netloc(self) -> str:
        return self.host if self.port == 443 else f"{self.host}:{self.port}"

    def value(self, secret: str) -> str:
        if self.auth == "basic":
            return "Basic " + base64.b64encode(f"{self.prefix}:{secret}".encode()).decode()
        return self.prefix + secret


def _segments(path: str, where: str, wild: bool = True) -> tuple[str, ...]:
    segs = path.split("/")[1:] if isinstance(path, str) else []
    if not isinstance(path, str) or not path.startswith("/") or any(not s or s in (".", "..") or re.search(r"[%?#;\\\s\x00-\x1f]", s) for s in segs):
        raise ValueError(f"{where}：路径必须以 / 开头，写解码后的完整路径，不能有空段、.. 或 % ? # ;")
    if any("*" in s and (not wild or s not in ("*", "**")) for s in segs) or "**" in segs[:-1] or all("*" in s for s in segs):
        raise ValueError(f"{where}：* 只能代表一整段，** 只能在最后，并且至少有一段是固定的")
    return tuple(segs)


def _rules(raw: dict, where: str) -> list[Rule]:
    if not isinstance(raw, dict):
        raise ValueError(f"{where}：规则格式无效")
    if "git" in raw:
        if set(raw) - {"git", "access"} or raw.get("access", "read") not in ("read", "write"):
            raise ValueError(f"{where}：git 规则只有 git 和 access（read 或 write）")
        repo = _segments(raw["git"], where, wild=False)
        out = []
        # Smart HTTP has exactly these requests. The first tells which operation follows, so a reader does not get the push one.
        for op in ("git-upload-pack", "git-receive-pack")[:2 if raw.get("access") == "write" else 1]:
            out += [Rule(frozenset({"GET"}), (*repo, "info", "refs"), {"service": frozenset({op})}), Rule(frozenset({"POST"}), (*repo, op), {})]
        return out
    if set(raw) - {"methods", "path", "query"} or not isinstance(raw.get("methods"), list) or not raw["methods"]:
        raise ValueError(f"{where}：规则需要 methods 和 path，可以有 query")
    if bad := [m for m in raw["methods"] if m not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")]:
        raise ValueError(f"{where}：不支持的方法 {bad}")
    query = raw.get("query") or {}
    if not isinstance(query, dict):
        raise ValueError(f'{where}：query 写成 {{参数: "*"}} 或 {{参数: [值]}}')
    return [Rule(frozenset(raw["methods"]), _segments(raw.get("path"), where),
                 {str(k): None if v == "*" else frozenset(str(x) for x in (v if isinstance(v, list) else [v])) for k, v in query.items()})]


_FIELDS = {"upstream", "secret", "auth", "agents", "forward_headers", "private", "ca_file", "max_up_mb", "max_down_mb", "idle_timeout", "timeout"}


def load(path: Path) -> dict[str, Service]:
    raw = yaml.safe_load(Path(path).read_text("utf-8"))
    if not isinstance(raw, dict) or set(raw) != {"services"} or not isinstance(raw["services"], dict) or not raw["services"]:
        raise ValueError("凭证代理的配置需要并且只能有 services")
    out = {}
    for name, s in raw["services"].items():
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", name) or not isinstance(s, dict):
            raise ValueError(f"服务名称或内容无效：{printable(str(name), 80)}")
        identity._valid(AUDIENCE, [scope(name)])
        if unknown := set(s) - _FIELDS:
            raise ValueError(f"{name}：未知字段 {sorted(map(str, unknown))}")
        u = urlsplit(str(s.get("upstream", "")))
        host = (u.hostname or "").rstrip(".")
        private = s.get("private", False)
        if u.scheme != "https" or u.path not in ("", "/") or u.query or u.fragment or u.username is not None or not isinstance(private, bool):
            raise ValueError(f"{name}：upstream 必须是 https://域名，不带路径和账号。密钥不经过明文连接")
        if not egress.HOST.match(host) or ("." not in host and not private) or egress.decide(egress.Rule([host], [u.port or 443]), host, u.port or 443):
            raise ValueError(f"{name}：upstream 的域名无效。不能使用 IP 地址；内部短域名需要 private: true")
        ref = secretstore.REF.fullmatch(str(s.get("secret", "")))
        if not ref:
            raise ValueError(f"{name}：secret 必须是 vault:// 引用，不能写真实的值")
        auth = s.get("auth") or {"type": "bearer"}
        kind = auth.get("type") if isinstance(auth, dict) else None
        if kind == "bearer" and set(auth) == {"type"}:
            header, prefix = "authorization", "Bearer "
        elif kind == "basic" and set(auth) == {"type", "user"} and re.fullmatch(r"[\x21-\x39\x3b-\x7e]+", str(auth["user"])):
            header, prefix = "authorization", str(auth["user"])
        elif kind == "header" and {"type", "name"} <= set(auth) <= {"type", "name", "prefix"} and _HEADER.fullmatch(str(auth["name"])) \
                and re.fullmatch(r"[\x20-\x7e]{0,40}", str(auth.get("prefix", ""))) \
                and auth["name"].lower() not in {"host", "content-length", "transfer-encoding", "connection", "te", "trailer", "upgrade", "expect"} | FORWARD:
            header, prefix = auth["name"].lower(), str(auth.get("prefix", ""))
        else:
            raise ValueError(f"{name}：auth 是 {{type: bearer}}、{{type: basic, user: 用户名}} 或 {{type: header, name: 请求头, prefix: 前缀}}")
        forward = {str(h).lower() for h in s.get("forward_headers") or []}
        if bad := sorted(h for h in forward if not _HEADER.fullmatch(h) or _NEVER.search(h) or h == header):
            raise ValueError(f"{name}：不能转发这些请求头 {bad}")
        limits = {k: s[k] for k in ("max_up_mb", "max_down_mb", "idle_timeout", "timeout") if k in s}
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < v < 1e6 for v in limits.values()):
            raise ValueError(f"{name}：上限必须是正数")
        agents = s.get("agents")
        if not isinstance(agents, dict) or not agents or any(not isinstance(r, list) or not r for r in agents.values()):
            raise ValueError(f"{name}：agents 要写明每个 Agent 的规则")
        ca = str(Path(path).parent / s["ca_file"]) if s.get("ca_file") else ""
        out[name] = Service(name, host, u.port or 443, ref[1], kind, header, prefix,
                            {str(a): [x for r in rs for x in _rules(r, f"{name}/{a}")] for a, rs in agents.items()}, forward, private, ca, **limits)
    return out


def scope(service: str) -> str:
    return f"use:{service}"


def parse_path(raw: bytes) -> list[str]:
    """Decode once and refuse everything that another server could read as a different path. The proxy sends what it checked, encoded again."""
    if not _RAW_PATH.fullmatch(raw):
        raise Refused(400, "路径无效")
    segs = []
    parts = raw.split(b"/")[1:]
    for i, p in enumerate(parts):
        try:
            s = unquote_to_bytes(p).decode("utf-8")
        except UnicodeDecodeError:
            raise Refused(400, "路径无效") from None
        folded = unicodedata.normalize("NFKC", s)  # a full-width slash or dot becomes a plain one on some servers
        if (not s and i < len(parts) - 1) or re.search(r"[/\\%;?#\x00-\x1f\x7f-\x9f]", s + folded) or re.fullmatch(r"\s*\.+\s*", folded) or s != s.strip():
            raise Refused(400, "路径中有 ..、空段、编码的分隔符或控制字符")
        segs.append(s)
    return segs


def parse_query(raw: bytes) -> list[tuple[str, str]]:
    if not _RAW_QUERY.fullmatch(raw):
        raise Refused(400, "查询参数无效")
    try:
        q = parse_qsl(raw.decode("ascii"), keep_blank_values=True, errors="strict", max_num_fields=100)
    except ValueError:
        raise Refused(400, "查询参数无效") from None
    if any(re.search(r"[\x00-\x1f\x7f]", k + v) for k, v in q):
        raise Refused(400, "查询参数无效")
    return q


# ---------- the secret in answers ----------

class Mask:
    """Replaces the secret in an answer, also when it is split over two chunks. Same length, so Content-Length stays right.

    It finds the value as it is and in the usual encodings (Base64 at any offset, percent, JSON, hex). It is for a server that repeats the
    request by accident, such as a debug page. A server that wants to give the secret away can always write it another way.
    """

    def __init__(self, secret: str, sent: str):
        raw, found = secret.encode(), {secret, sent, quote(secret, safe=""), quote(secret), json.dumps(secret)[1:-1], secret.replace("/", "\\/")}
        found |= {re.sub("%..", lambda m: m[0].lower(), x) for x in found} | {raw.hex(), raw.hex().upper()}
        for off in range(3):
            whole = base64.b64encode(b"\0" * off + raw).decode()
            core = whole[(0, 2, 3)[off]:len(whole) - (0, 3, 2)[(off + len(raw)) % 3]]  # only the characters that depend on nothing but the secret
            found |= {core, core.replace("+", "-").replace("/", "_"), core.replace("/", "\\/")}
        self.needles = sorted((x.encode() for x in found), key=len, reverse=True)
        self.longest, self.tail, self.hits = len(self.needles[0]), b"", 0

    def feed(self, data: bytes, end: bool = False) -> bytes:
        buf = self.tail + data
        for n in self.needles:
            if c := buf.count(n):
                self.hits += c
                buf = buf.replace(n, b"*" * len(n))
        # Always hold back the same number of bytes. Holding back only what looks like the start of the secret would tell an agent, by the
        # delay of text it had echoed, that its guess of the first characters is right.
        keep = 0 if end else min(self.longest - 1, len(buf))
        self.tail = buf[len(buf) - keep:]
        return buf[:len(buf) - keep]

    def text(self, value: bytes) -> bytes:
        keep, self.tail = self.tail, b""
        out, self.tail = self.feed(value, end=True), keep
        return out


# ---------- proxy ----------

def _caller_token(headers: list[tuple[bytes, bytes]]) -> str:
    """X-ADSS-Token, or the Authorization header that a normal client can send: Bearer (curl), token (gh) or the Basic password (git)."""
    own = [v for k, v in headers if k == b"x-adss-token"]
    auth = [v for k, v in headers if k == b"authorization"]
    if len(own) > 1 or (not own and len(auth) > 1):
        raise Refused(400, "只能有一个令牌")
    if own:
        return own[0].decode("latin-1").strip()
    if not auth:
        return ""
    kind, _, value = auth[0].decode("latin-1").strip().partition(" ")
    if kind.lower() in ("bearer", "token"):
        return value.strip()
    try:
        return base64.b64decode(value.strip(), validate=True).decode().partition(":")[2] if kind.lower() == "basic" else ""
    except ValueError:
        return ""


def _killed(agent: str) -> bool:
    from .gate import State
    try:
        return bool(State().killed(agent))
    except (sqlite3.Error, OSError):
        return True  # default deny


class App:
    """ASGI application. `only`: a listener for one service without the /<service> prefix, for clients that cannot add a prefix (gh)."""

    def __init__(self, services: dict[str, Service], only: str = "", max_open: int = 32):
        if only and only not in services:
            raise ValueError(f"配置中没有服务 {only}")
        self.services, self.only, self.max_open = services, only, max_open
        self.open: dict[str, int] = {}
        self.failures: list[float] = []

    async def __call__(self, scope_, receive, send) -> None:
        if scope_["type"] != "http":
            return
        rec = {"agent": "", "user": "", "service": "", "method": scope_["method"][:16], "path": "", "status": 0, "reason": "",
               "bytes_up": 0, "bytes_down": 0, "masked": 0}
        start, state = time.time(), {"started": False}
        try:
            await self._handle(scope_, receive, send, rec, state)
        except Refused as e:
            rec["reason"] = str(e)
            if not state["started"]:  # otherwise return without an end: the server cuts the connection, and the client sees a broken answer
                rec["status"] = e.status
                await _answer(send, e)
        except Exception as e:  # the type only: a message could hold part of the request
            rec["reason"] = f"内部错误 {type(e).__name__}"
            if not state["started"]:
                rec["status"] = 500
                await _answer(send, Refused(500, "内部错误，请求没有完成"))
        finally:
            if rec["agent"]:
                await asyncio.to_thread(emit, "cred_proxy", "credproxy", decision="deny" if rec["reason"] else "allow", **rec,
                                        latency_ms=round((time.time() - start) * 1000))

    async def _handle(self, sc, receive, send, rec: dict, state: dict) -> None:
        headers = sc["headers"]
        svc, rule_path, query = await asyncio.to_thread(self._decide, sc, headers, rec)
        agent = rec["agent"]
        if self.open.get(agent, 0) >= self.max_open:
            raise Refused(503, "并发请求超过上限")
        self.open[agent] = self.open.get(agent, 0) + 1
        try:
            await self._supervise(svc, rule_path, query, headers, receive, send, rec, state)
        finally:
            self.open[agent] -= 1

    def _decide(self, sc, headers, rec: dict) -> tuple[Service, str, str]:
        """Who, then what. No secret has been read yet."""
        token = _caller_token(headers)
        try:
            claims = identity.check(token, AUDIENCE)
        except ValueError as e:
            if token:  # git and curl first ask without a token: that is not an attack
                now = time.time()
                self.failures = [t for t in self.failures if now - t < AUTH_WINDOW] + [now]
                if len(self.failures) <= AUTH_LIMIT:
                    emit("cred_proxy_auth_failed", "credproxy", reason=str(e)[:200], last_logged=len(self.failures) == AUTH_LIMIT)
            raise Refused(401, f"需要受众为 {AUDIENCE} 的有效令牌（adss cred-proxy token）") from None
        rec |= {"agent": claims["act"]["sub"], "user": claims["sub"], "token": claims["jti"]}
        if _killed(rec["agent"]):
            raise Refused(403, "Kill Switch 已启用，或无法确认它的状态")
        segs = parse_path(sc["raw_path"])
        name = self.only or segs.pop(0)
        # The log gets the decoded path without secrets and personal data, and the names of the query parameters, not their values.
        rec["path"] = printable(guard.redact_sensitive("/" + "/".join(segs))[0], 300)
        svc = self.services.get(name)
        if not svc or rec["agent"] not in svc.agents or scope(name) not in claims["scope"].split(" "):
            raise Refused(403, f"{rec['agent']} 没有获准使用服务 {printable(name, 60)}")
        rec["service"] = name
        query = parse_query(sc["query_string"])
        rec["query"] = [printable(k, 60) for k, _ in query][:20]
        rules = [r for r in svc.agents[rec["agent"]] if r.path_ok(sc["method"], segs)]
        if not rules:
            raise Refused(403, "这个方法和路径不在规则中")
        problems = [r.query_problem(query) for r in rules]
        if None not in problems:
            raise Refused(403, f"查询参数 {printable(problems[0], 60)} 不在规则中")
        names = [k for k, _ in headers]
        length = [v for k, v in headers if k == b"content-length"]
        if len(length) > 1 or (length and b"transfer-encoding" in names):  # two ways to say where the body ends: request smuggling
            raise Refused(400, "请求长度不明确")
        if length and int(length[0]) > svc.max_up_mb * 1_000_000:
            raise Refused(413, "请求超过大小上限")
        return svc, "/" + "/".join(quote(s, safe="!$&'()*+,=:@~") for s in segs), urlencode(query)

    async def _supervise(self, svc: Service, path: str, query: str, headers, receive, send, rec: dict, state: dict) -> None:
        """Run the request, and end it on the time limit, the kill switch, or when the client has gone."""
        body_done = asyncio.Event()

        async def gone():
            await body_done.wait()
            while (await receive())["type"] != "http.disconnect":
                pass
        work = asyncio.create_task(self._forward(svc, path, query, headers, receive, send, rec, state, body_done))
        left = asyncio.create_task(gone())
        end = time.monotonic() + svc.timeout
        try:
            while True:
                await asyncio.wait({work, left}, timeout=min(egress.KILL_POLL, max(0.01, end - time.monotonic())), return_when=asyncio.FIRST_COMPLETED)
                if work.done():
                    return work.result()
                if left.done():
                    raise Refused(499, "客户端断开")
                if time.monotonic() >= end:
                    raise Refused(504, "超过时间上限")
                if await asyncio.to_thread(_killed, rec["agent"]):
                    raise Refused(403, "Kill Switch 已启用，或无法确认它的状态")
        finally:
            work.cancel()
            left.cancel()
            await asyncio.gather(work, left, return_exceptions=True)

    async def _forward(self, svc: Service, path: str, query: str, headers, receive, send, rec: dict, state: dict, body_done: asyncio.Event) -> None:
        import httpx2
        cap_up, cap_down = svc.max_up_mb * 1_000_000, svc.max_down_mb * 1_000_000

        async def body():
            more = True
            while more:
                try:
                    msg = await asyncio.wait_for(receive(), svc.idle_timeout)
                except asyncio.TimeoutError:
                    raise Refused(408, "等待请求内容超时") from None
                if msg["type"] == "http.disconnect":
                    raise Refused(499, "客户端断开")
                data, more = msg.get("body", b""), msg.get("more_body", False)
                rec["bytes_up"] += len(data)
                if rec["bytes_up"] > cap_up:
                    raise Refused(413, "请求超过大小上限")
                if data:
                    yield data
            body_done.set()

        given = dict(headers)
        has_body = b"transfer-encoding" in given or given.get(b"content-length", b"0").strip(b"0") != b""
        if not has_body:
            body_done.set()
        out = [(k, v) for k, v in headers if k.decode("latin-1") in FORWARD | svc.forward]
        if b"user-agent" not in given:
            out.append((b"user-agent", b"adss-cred-proxy"))
        if has_body and b"content-length" in given:
            out.append((b"content-length", given[b"content-length"]))
        out += [(b"host", svc.netloc.encode()), (b"accept-encoding", b"identity"), (b"connection", b"close")]
        try:  # resolve once and connect to that address: a second lookup could give another one
            ip = await egress.resolve(egress.Rule(private=[svc.host] if svc.private else []), svc.host, svc.port)
        except PermissionError as e:
            raise Refused(502, f"上游{e}") from None
        except OSError:
            raise Refused(502, "无法解析上游域名") from None
        try:
            rec["lease"], secret = await asyncio.to_thread(secretstore.lease, svc.secret, AUDIENCE, 60)  # each time: a disabled key stops the next call
        except secretstore.SecretError:
            raise Refused(503, f"保险库没有给出密钥 {svc.secret}：它不存在、已停用，或没有授权给 {AUDIENCE}") from None
        if not re.fullmatch(r"[\x21-\x7e]{%d,}" % MIN_SECRET, secret):
            raise Refused(503, f"密钥 {svc.secret} 少于 {MIN_SECRET} 个字符，或含有空格、换行和非 ASCII 字符")
        mask = Mask(secret, svc.value(secret))
        out.append((svc.header.encode(), svc.value(secret).encode()))
        url = httpx2.URL(scheme="https", host=ip, port=svc.port, raw_path=(path + (f"?{query}" if query else "")).encode("ascii"))
        limits = httpx2.Timeout(svc.idle_timeout, connect=min(15, svc.idle_timeout))
        # trust_env=False: no proxy and no .netrc from the environment. A redirect is never followed here. One connection for one request.
        async with httpx2.AsyncClient(verify=svc.tls, trust_env=False, follow_redirects=False, timeout=limits) as client:
            try:
                req = client.build_request(rec["method"], url, headers=out, content=body() if has_body else None,
                                           extensions={"sni_hostname": svc.host, "timeout": limits.as_dict()})
                r = await client.send(req, stream=True)
                try:
                    await self._answer(svc, path, r, mask, cap_down, send, rec, state)
                finally:
                    await r.aclose()
            except httpx2.TimeoutException:
                raise Refused(504, "上游超时") from None
            except httpx2.HTTPError as e:  # includes a certificate that does not fit the host
                raise Refused(502, f"上游连接失败（{type(e).__name__}）") from None
            finally:
                rec["masked"] = mask.hits  # more than 0: this server repeats credentials

    async def _answer(self, svc: Service, path: str, r, mask: Mask, cap: float, send, rec: dict, state: dict) -> None:
        origin = f"https://{svc.netloc}"
        base = origin if self.only else f"/{svc.name}"  # what the client puts in front of a path
        if r.status_code == 401:  # about our secret, not about the caller's token
            raise Refused(502, f"上游拒绝了密钥 {svc.secret}：可能已过期或已吊销")
        if r.headers.get("content-encoding", "identity").strip().lower() not in ("", "identity"):
            raise Refused(502, "上游返回了压缩的内容，无法检查其中有没有密钥")
        out = [(b"connection", b"close")]
        for k, v in r.headers.raw:
            name = k.decode("latin-1").lower()
            if name == "location":
                there = urlsplit(urljoin(origin + path, v.decode("latin-1")))
                same = (there.scheme, there.netloc.lower()) in (("https", svc.netloc), ("https", f"{svc.host}:{svc.port}")) and re.fullmatch(rb"[!-\[\]-~]+", v)
                if not same:
                    if 300 <= r.status_code < 400:  # not passed on either: some clients would send the caller's token there
                        raise Refused(502, f"上游要求跳转到其他地址 {printable(there.hostname or '无效', 80)}，已停止")
                    continue
                v = (base + (there.path or "/") + (f"?{there.query}" if there.query else "")).encode("latin-1")
            elif name == "link":  # pages of a list
                v = v.replace(f"<{origin}/".encode(), f"<{base}/".encode())
            if not _DROP_BACK.match(name):
                out.append((mask.text(k).lower(), mask.text(v)))
        length = r.headers.get("content-length", "")
        if length.isdigit() and int(length) > cap and rec["method"] != "HEAD":
            raise Refused(502, "回答超过大小上限")
        state["started"], rec["status"] = True, r.status_code
        await send({"type": "http.response.start", "status": r.status_code, "headers": out})
        async for chunk in r.aiter_raw():
            rec["bytes_down"] += len(chunk)
            if rec["bytes_down"] > cap:
                raise Refused(502, "回答超过大小上限")
            if data := mask.feed(chunk):
                await send({"type": "http.response.body", "body": data, "more_body": True})
        await send({"type": "http.response.body", "body": mask.feed(b"", end=True)})


async def _answer(send, e: Refused) -> None:
    body = f"ADSS 凭证代理：{e}\n".encode()
    head = [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode()), (b"connection", b"close")]
    if e.status == 401:
        head.append((b"www-authenticate", b'Basic realm="adss-cred-proxy"'))  # git sends the password of its URL or helper only after this
    await send({"type": "http.response.start", "status": e.status, "headers": head})
    await send({"type": "http.response.body", "body": body})


def server(app: App):
    import uvicorn
    return uvicorn.Server(uvicorn.Config(app, http="h11", ws="none", lifespan="off", log_level="critical", access_log=False, server_header=False,
                                         proxy_headers=False, limit_concurrency=256, timeout_graceful_shutdown=5))


def listen(port: int = 0, path: Path | None = None) -> socket.socket:
    if path is None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        return s
    if path.exists() and stat.S_ISSOCK(path.lstat().st_mode):
        path.unlink()  # left over from the last run
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o117)  # the group may connect: the agent runs as another user than the proxy
    try:
        s.bind(str(path))
    finally:
        os.umask(old)
    return s


def check(services: dict[str, Service]) -> list[str]:
    """What stands between the configuration and a working call. Reads names and rules of the vault, not values."""
    vault, agents = {v["name"]: v for v in secretstore.listing()}, {a["id"]: a for a in identity.listing()}
    out = []
    for s in services.values():
        v = vault.get(s.secret)
        if not v:
            out.append(f"{s.name}：保险库中没有 {s.secret}")
        elif v["state"] != "active" or AUDIENCE not in v["allow"]:
            out.append(f"{s.name}：{s.secret} 已停用，或没有授权给 {AUDIENCE}")
        elif others := sorted(set(v["allow"]) & set(s.agents)):
            out.append(f"{s.name}：{s.secret} 也直接授权给 {'、'.join(others)}，它可以绕过这里的规则")
        for a in s.agents:
            if a not in agents or agents[a]["state"] != "active":
                out.append(f"{s.name}：Agent {a} 没有有效身份")
            elif scope(s.name) not in json.loads(agents[a]["grants"]).get(AUDIENCE, []):
                out.append(f"{s.name}：Agent {a} 的身份没有授权 {AUDIENCE}={scope(s.name)}")
    return out


def register(sub) -> None:
    p = sub.add_parser("cred-proxy", help="K15 凭证代理：Agent 调用 API 和 Git，但拿不到真实密钥")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("serve")
    x.add_argument("config", type=Path)
    x.add_argument("--port", type=int, default=8797)
    x.add_argument("--socket", type=Path, help="改为监听 Unix 套接字，只服务 --service 一个服务，路径不带服务名。用于 gh 和没有网络的容器")
    x.add_argument("--service", default="")
    s.add_parser("check", help="检查配置、保险库授权和 Agent 身份").add_argument("config", type=Path)
    x = s.add_parser("token", help="取得短期令牌。客户端凭证从终端或标准输入读取")
    x.add_argument("agent")
    x.add_argument("--service", action="append", required=True)
    x.add_argument("--user", help="代表用户模式：由本人在终端登录")
    x.add_argument("--ttl", type=int, default=900)

    def run(a) -> int:
        if a.action == "token":
            import getpass

            from . import people
            subject = None
            if a.user:
                people.login(a.user)
                subject = identity.user_token(a.user)
            secret = getpass.getpass("客户端凭证：") if sys.stdin.isatty() else sys.stdin.read().strip()
            print(identity.issue(a.agent, secret, AUDIENCE, [scope(n) for n in a.service], subject, a.ttl))
            return 0
        services = load(a.config)
        if a.action == "check":
            for problem in (found := check(services)):
                print(problem)
            print(f"{len(services)} 个服务，{len(found)} 个问题")
            return 2 if found else 0
        if bool(a.socket) != bool(a.service):
            raise ValueError("--socket 和 --service 要一起使用")
        app = App(services, a.service)
        sock = listen(a.port, a.socket)
        print(f"凭证代理 {a.socket or 'http://127.0.0.1:%d/<服务>/' % sock.getsockname()[1]}", flush=True)
        try:
            asyncio.run(server(app).serve(sockets=[sock]))
        except KeyboardInterrupt:
            pass
        return 0
    p.set_defaults(fn=run)
