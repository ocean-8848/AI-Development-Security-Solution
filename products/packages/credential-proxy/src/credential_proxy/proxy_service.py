"""K15 credential proxy, with keys from K11: an agent calls an API or a Git server without ever holding the real secret.

The agent calls http://127.0.0.1:<port>/<service>/... with a short K12 token. The proxy checks the token, matches agent, method, path and query
against rules (default deny), takes the secret from the vault, and sends the request over HTTPS to the one host written for this service.
It is a reverse proxy: it opens no TLS and needs no extra root certificate on the side of the agent.

With `via`, the connection goes through a company proxy (HTTP CONNECT). That proxy sees host names and byte counts, never the request: TLS ends at the
upstream, whose name is checked here. But the proxy also resolves the name, so the check for private addresses does not happen here. The agent cannot
choose the name, and an internal machine would need a valid certificate for it.
"""
from __future__ import annotations

import asyncio
import base64
import getpass
import json
import os
import re
import signal
import socket
import sqlite3
import ssl
import stat
import sys
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote_to_bytes, urlencode, urljoin, urlsplit

from execution_control.agent_stop import KILL_POLL, STOPPED, StopControl
from human_approval import reviewers
from inspection_runtime import config_files
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, held_open
from security_policies import outbound_addresses
from security_policies.redaction import redact_sensitive
from .other_tools import identities, vault

# Audience of the caller's token, and the name in the allow list of a vault entry. It is stored in grants and in the vault, so it stays as older versions wrote it.
AUDIENCE = "adss-cred-proxy"
VAULT_REF = re.compile(r"vault://([A-Za-z0-9_./-]+)")
MIN_SECRET = 8                    # a shorter value cannot be masked in an answer without damage to normal text
AUTH_WINDOW, AUTH_LIMIT = 60.0, 20  # failed logins written to the log in a minute
REST_SECONDS, REST_BYTES = 2.0, 16_000_000  # how much of a refused request is still read, so that its client gets to the answer
RELOAD_POLL = 1.0                 # seconds between looks at the configuration file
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


CHANGED = "配置已改变，这个请求不再允许"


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


@dataclass(frozen=True)
class Limits:
    """For one agent on one service, all proxy processes of this host together."""
    per_minute: int = 600
    up_mb_hour: float = 200


USE_SCHEMA = "CREATE TABLE IF NOT EXISTS cred_use(agent TEXT, service TEXT, width INTEGER, slot INTEGER, n INTEGER, PRIMARY KEY(agent, service, width, slot))"


def charge(agent: str, service: str, requests: int, size: int, limits: Limits) -> None:
    """Count before the request goes out. Raises Refused over a limit, and when the count cannot be read or written.

    Slots of 10 seconds and of a minute. The slot that is only partly inside the window counts in full, so that no 60 seconds and
    no hour ever hold more than the limit, wherever they begin."""
    now = time.time()
    try:
        with db(USE_SCHEMA) as c:
            for width, slots, n, cap, what in ((10, 7, requests, limits.per_minute, "每分钟的请求数"), (60, 61, size, limits.up_mb_hour * 1_000_000, "每小时的上传量")):
                if not n:
                    continue
                key, slot = (agent, service, width), int(now // width)
                if c.execute("SELECT coalesce(sum(n), 0) FROM cred_use WHERE agent=? AND service=? AND width=? AND slot>?", (*key, slot - slots)).fetchone()[0] + n > cap:
                    raise Refused(429, f"{what}超过上限")
                c.execute("DELETE FROM cred_use WHERE agent=? AND service=? AND width=? AND slot<=?", (*key, slot - slots))
                c.execute("INSERT INTO cred_use VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET n = n + excluded.n", (*key, slot, n))
    except (sqlite3.Error, OSError, RuntimeError):
        raise Refused(503, "无法确认用量") from None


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
    via: str = ""                    # company proxy, http://host:port
    limits: Limits = Limits()
    agent_limits: dict[str, Limits] = field(default_factory=dict)

    def __post_init__(self):
        self.tls = ssl.create_default_context(cafile=self.ca_file or None)

    @property
    def netloc(self) -> str:
        return self.host if self.port == 443 else f"{self.host}:{self.port}"

    def value(self, secret: str) -> str:
        if self.auth == "basic":
            return "Basic " + base64.b64encode(f"{self.prefix}:{secret}".encode()).decode()
        return self.prefix + secret

    def same_target(self, other: "Service") -> bool:
        """Would a request that is already running go to the same place with the same secret?"""
        where = lambda s: (s.host, s.port, s.secret, s.auth, s.header, s.prefix, s.private, s.ca_file, s.via)
        return where(self) == where(other)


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


_FIELDS = {"upstream", "secret", "auth", "agents", "forward_headers", "private", "ca_file", "max_up_mb", "max_down_mb", "idle_timeout", "timeout", "via", "limits"}


def _via(value, where: str) -> str:
    """"" is a direct connection. Never from the environment: whoever sets HTTPS_PROXY would choose the way of the secret."""
    if value in ("", None):
        return ""
    u = urlsplit(value) if isinstance(value, str) else urlsplit("")
    if u.scheme != "http" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*:\d{1,5}", u.netloc) or not u.port or u.path not in ("", "/") or u.query or u.fragment:
        raise ValueError(f"{where}：via 必须是 http://代理:端口，不带账号和路径")
    return f"http://{u.netloc}"


def _limits(raw, where: str, base: Limits = Limits()) -> Limits:
    if not isinstance(raw, dict) or set(raw) - {"per_minute", "up_mb_hour"} or any(isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < v < 1e9 for v in raw.values()) \
            or not isinstance(raw.get("per_minute", 1), int):
        raise ValueError(f"{where}：limits 是 {{per_minute: 次数, up_mb_hour: MB}}，都是正数。可以用 agents 为一个 Agent 单独写")
    return Limits(**{"per_minute": base.per_minute, "up_mb_hour": base.up_mb_hour} | raw)


@config_files.named
def load(path: Path) -> dict[str, Service]:
    raw = config_files.mapping(path)
    if not {"services"} <= set(raw) <= {"services", "via"} or not isinstance(raw["services"], dict) or not raw["services"]:
        raise ValueError("凭证代理的配置需要 services，可以有 via，不能有其他字段")
    everywhere = _via(raw.get("via"), "全局")
    out = {}
    for name, s in raw["services"].items():
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", name) or not isinstance(s, dict):
            raise ValueError(f"服务名称或内容无效：{printable(str(name), 80)}")
        if unknown := set(s) - _FIELDS:
            raise ValueError(f"{name}：未知字段 {sorted(map(str, unknown))}")
        u = urlsplit(str(s.get("upstream", "")))
        host = (u.hostname or "").rstrip(".")
        private = s.get("private", False)
        if u.scheme != "https" or u.path not in ("", "/") or u.query or u.fragment or u.username is not None or not isinstance(private, bool):
            raise ValueError(f"{name}：upstream 必须是 https://域名，不带路径和账号。密钥不经过明文连接")
        if not outbound_addresses.HOST.match(host) or ("." not in host and not private) or outbound_addresses.decide(outbound_addresses.Hosts([host], [u.port or 443]), host, u.port or 443):
            raise ValueError(f"{name}：upstream 的域名无效。不能使用 IP 地址；内部短域名需要 private: true")
        ref = VAULT_REF.fullmatch(str(s.get("secret", "")))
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
        lim = s.get("limits") or {}
        own = lim.get("agents") or {} if isinstance(lim, dict) else None
        if not isinstance(own, dict) or set(own) - set(agents):
            raise ValueError(f"{name}：limits 的 agents 只能写 agents 中有的 Agent")
        base = _limits({k: v for k, v in lim.items() if k != "agents"}, name)
        ca = str(Path(path).parent / s["ca_file"]) if s.get("ca_file") else ""
        if ca and not Path(ca).is_file():
            raise ValueError(f"{name}：找不到 ca_file：{ca}")
        out[name] = Service(name, host, u.port or 443, ref[1], kind, header, prefix,
                            {str(a): [x for r in rs for x in _rules(r, f"{name}/{a}")] for a, rs in agents.items()}, forward, private, ca, **limits,
                            via=_via(s["via"], name) if "via" in s else everywhere, limits=base,
                            agent_limits={str(a): _limits(x, f"{name}/{a}", base) for a, x in own.items()})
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
    try:
        return bool(StopControl().killed(agent))
    except (sqlite3.Error, OSError):
        return True  # default deny


class App:
    """ASGI application. `only`: a listener for one service without the /<service> prefix, for clients that cannot add a prefix (gh)."""

    def __init__(self, services: dict[str, Service], only: str = "", max_open: int = 32):
        if only and only not in services:
            raise ValueError(f"配置中没有服务 {only}")
        identities(), vault()  # a missing tool is named now, and not to the first agent that calls
        self.stop = StopControl()
        self.services, self.only, self.max_open = services, only, max_open
        self.open: dict[str, int] = {}
        self.failures: list[float] = []
        self.limited: dict[str, list[float]] = {}      # agent -> times of refusals over a limit that were logged
        self.running: dict[asyncio.Future, tuple] = {}  # what each open request was allowed for. The future ends it.
        self.kills: dict[str, tuple[float, asyncio.Task]] = {}
        # SQLite has one writer at a time. Our own threads would wait for each other in its back-off sleeps, so one thread does all the writing.
        # A call to an external vault can take seconds and gets its own threads: a slow vault does not delay the kill switch or other services.
        self.state, self.vault = ThreadPoolExecutor(1), ThreadPoolExecutor(32)
        with db(USE_SCHEMA):
            pass
        self.keep = held_open()

    def _begin(self, agent: str) -> str:
        """Register the request. "" when that is not possible: it is refused then (default deny)."""
        try:
            return self.stop.begin(agent, "经过凭证代理的请求")
        except sqlite3.Error:
            return ""

    def _end(self, running: str) -> None:
        try:
            self.stop.end(running)
        except (sqlite3.Error, OSError):  # the entry stays, so a stop is not reported as confirmed: the safe side
            pass

    async def _db(self, f, *args, **kw):
        return await asyncio.get_running_loop().run_in_executor(self.state, lambda: f(*args, **kw))

    async def reload(self, path: Path) -> bool:
        """Take a new configuration. A broken one changes nothing and is reported. Open requests that it no longer allows end now."""
        try:
            new = await asyncio.to_thread(read, path)
        except Exception as e:  # whatever is wrong with the file, the old rules stay
            why = printable(str(e) if isinstance(e, (ValueError, OSError)) else type(e).__name__, 300)
            print(f"新配置无效，继续使用旧配置：{why}", file=sys.stderr, flush=True)
            await self._db(emit, "cred_proxy_config", "credproxy", ok=False, reason=why)
            return False
        old, self.services = self.services, new
        ended = [f for f, (svc, *asked) in self.running.items() if not self._still(svc, *asked)]
        for f in ended:
            if not f.done():
                f.set_result(None)
        await self._db(emit, "cred_proxy_config", "credproxy", ok=True, services=sorted(new), removed=sorted(set(old) - set(new)), ended=len(ended))
        print(f"已换用新配置：{len(new)} 个服务，结束了 {len(ended)} 个不再允许的请求", flush=True)
        return True

    def _still(self, svc: Service, agent: str, method: str, segs: list[str], query: list) -> bool:
        now = self.services.get(svc.name)
        return bool(now and now.same_target(svc) and any(r.path_ok(method, segs) and r.query_problem(query) is None for r in now.agents.get(agent, [])))

    async def _stopped(self, agent: str) -> bool:
        """The kill switch for open requests: requests of one agent share one read."""
        at, task = self.kills.get(agent, (0.0, None))
        if task is None or time.monotonic() - at > KILL_POLL / 2:
            task = asyncio.create_task(asyncio.to_thread(_killed, agent))
            self.kills[agent] = (time.monotonic(), task)
        return await asyncio.shield(task)

    async def __call__(self, scope_, receive, send) -> None:
        if scope_["type"] != "http":
            return
        rec = {"agent": "", "user": "", "service": "", "method": scope_["method"][:16], "path": "", "status": 0, "reason": "",
               "bytes_up": 0, "bytes_down": 0, "masked": 0}
        start, state = time.time(), {"started": False, "running": "", "read": False, "refused": False}

        async def read():
            msg = await receive()
            state["read"] = msg["type"] == "http.disconnect" or not msg.get("more_body", False)
            return msg
        try:
            await self._handle(scope_, read, send, rec, state)
        except Refused as e:
            rec["reason"] = str(e)
            if not state["started"]:  # otherwise return without an end: the server cuts the connection, and the client sees a broken answer
                rec["status"], state["refused"] = e.status, True
                await _answer(send, e)
        except Exception as e:  # the type only: a message could hold part of the request
            rec["reason"] = f"内部错误 {type(e).__name__}"
            if not state["started"]:
                rec["status"], state["refused"] = 500, True
                await _answer(send, Refused(500, "内部错误，请求没有完成"))
        finally:
            if state["running"]:
                await self._db(self._end, state["running"])
            if rec["agent"] and not (rec["status"] == 429 and self._quiet(rec)):
                await self._db(emit, "cred_proxy", "credproxy", decision="deny" if rec["reason"] else "allow", **rec,
                                        latency_ms=round((time.time() - start) * 1000))
        if state["refused"]:  # after the record: the request counts as ended, and the kill switch does not wait for its client
            if rec["status"] != 408:  # this client has stopped sending
                await _read_rest(read, state)
            await send({"type": "http.response.body", "body": b""})  # the server closes the connection now

    async def _handle(self, sc, receive, send, rec: dict, state: dict) -> None:
        headers = sc["headers"]
        svc, segs, query = await self._db(self._decide, sc, headers, rec, state)
        agent = rec["agent"]
        if not self._still(svc, agent, sc["method"], segs, query):  # the configuration changed since the decision
            raise Refused(403, CHANGED)
        if self.open.get(agent, 0) >= self.max_open:
            raise Refused(503, "并发请求超过上限")
        self.open[agent] = self.open.get(agent, 0) + 1
        cut = asyncio.get_running_loop().create_future()
        self.running[cut] = (svc, agent, sc["method"], segs, query)
        path = "/" + "/".join(quote(s, safe="!$&'()*+,=:@~") for s in segs)
        try:
            await self._supervise(svc, path, urlencode(query), headers, receive, send, rec, state, cut)
        finally:
            del self.running[cut]
            self.open[agent] -= 1

    def _quiet(self, rec: dict) -> bool:
        """An agent in a loop must not fill the log with refusals."""
        now = time.time()
        times = self.limited[rec["agent"]] = [t for t in self.limited.get(rec["agent"], []) if now - t < AUTH_WINDOW]
        if len(times) >= AUTH_LIMIT:
            return True
        times.append(now)
        rec["last_logged"] = len(times) == AUTH_LIMIT
        return False

    def _decide(self, sc, headers, rec: dict, state: dict) -> tuple[Service, list[str], list[tuple[str, str]]]:
        """Who, then what. No secret has been read yet."""
        token = _caller_token(headers)
        try:
            with db(USE_SCHEMA):  # one transaction for both: opening the shared state is most of the cost of a request
                claims = identities().check(token, AUDIENCE)
                agent = claims["act"]["sub"]
                rec |= {"agent": agent, "user": claims["sub"], "token": claims["jti"]}
                try:
                    segs, bad = parse_path(sc["raw_path"]), None
                except Refused as e:
                    segs, bad = [], e
                name = self.only or (segs.pop(0) if segs else "")
                svc = self.services.get(name)
                known = bool(not bad and svc and agent in svc.agents and scope(name) in claims["scope"].split(" "))
                rec["service"] = name if known else ""
                limits = svc.agent_limits.get(agent, svc.limits) if known else Limits()
                size = len(sc["raw_path"]) + len(sc["query_string"]) + sum(len(k) + len(v) for k, v in headers if k != b"x-adss-token")
                charge(agent, name if known else "-", 1, size if known else 0, limits)  # refused requests count too: nobody may try paths without end
                state["running"] = self._begin(agent)  # before the kill switch is read (AGT-23)
        except ValueError as e:
            if token:  # git and curl first ask without a token: that is not an attack
                now = time.time()
                self.failures = [t for t in self.failures if now - t < AUTH_WINDOW] + [now]
                if len(self.failures) <= AUTH_LIMIT:
                    emit("cred_proxy_auth_failed", "credproxy", reason=str(e)[:200], last_logged=len(self.failures) == AUTH_LIMIT)
            raise Refused(401, f"需要受众为 {AUDIENCE} 的有效令牌（credential-proxy token …）") from None
        if not state["running"] or _killed(agent):
            raise Refused(403, STOPPED)
        if bad:
            raise bad
        # The log gets the decoded path without secrets and personal data, and the names of the query parameters, not their values.
        rec["path"] = printable(redact_sensitive("/" + "/".join(segs))[0], 300)
        if not known:
            raise Refused(403, f"{agent} 没有获准使用服务 {printable(name, 60)}")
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
        if length and int(length[0]):
            charge(agent, name, 0, int(length[0]), limits)
        return svc, segs, query

    async def _supervise(self, svc: Service, path: str, query: str, headers, receive, send, rec: dict, state: dict,
                         cut: asyncio.Future) -> None:
        """Run the request, and end it on the time limit, the kill switch, a new configuration, or when the client has gone."""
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
                await asyncio.wait({work, left, cut}, timeout=min(KILL_POLL, max(0.01, end - time.monotonic())), return_when=asyncio.FIRST_COMPLETED)
                if work.done():
                    return work.result()
                if cut.done():
                    raise Refused(403, CHANGED)
                if left.done():
                    raise Refused(499, "客户端断开")
                if time.monotonic() >= end:
                    raise Refused(504, "超过时间上限")
                if await self._stopped(rec["agent"]):
                    raise Refused(403, STOPPED)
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
                    if not known_size:
                        await self._db(charge, rec["agent"], svc.name, 0, len(data), svc.agent_limits.get(rec["agent"], svc.limits))
                    yield data
            body_done.set()

        given = dict(headers)
        known_size = b"content-length" in given
        has_body = b"transfer-encoding" in given or given.get(b"content-length", b"0").strip(b"0") != b""
        if not has_body:
            body_done.set()
        out = [(k, v) for k, v in headers if k.decode("latin-1") in FORWARD | svc.forward]
        if b"user-agent" not in given:
            out.append((b"user-agent", b"credential-proxy"))
        if has_body and b"content-length" in given:
            out.append((b"content-length", given[b"content-length"]))
        out += [(b"host", svc.netloc.encode()), (b"accept-encoding", b"identity"), (b"connection", b"close")]
        try:  # resolve once and connect to that address: a second lookup could give another one. With `via`, the company proxy resolves.
            ip = svc.host if svc.via else await outbound_addresses.resolve(outbound_addresses.Hosts(private=[svc.host] if svc.private else []), svc.host, svc.port)
        except PermissionError as e:
            raise Refused(502, f"上游{e}") from None
        except OSError:
            raise Refused(502, "无法解析上游域名") from None
        try:  # each time: a disabled key stops the next call
            rec["lease"], secret = await asyncio.get_running_loop().run_in_executor(self.vault, vault().lease, svc.secret, AUDIENCE, 60)
        except vault().SecretError:  # the exact reason is in the log, for the operator
            raise Refused(503, f"密钥库没有给出密钥 {svc.secret}：它不存在、已停用、没有授权给 {AUDIENCE}，或外部密钥库没有回答") from None
        if not re.fullmatch(r"[\x21-\x7e]{%d,}" % MIN_SECRET, secret):
            raise Refused(503, f"密钥 {svc.secret} 少于 {MIN_SECRET} 个字符，或含有空格、换行和非 ASCII 字符")
        mask = Mask(secret, svc.value(secret))
        out.append((svc.header.encode(), svc.value(secret).encode()))
        url = httpx2.URL(scheme="https", host=ip, port=svc.port, raw_path=(path + (f"?{query}" if query else "")).encode("ascii"))
        limits = httpx2.Timeout(svc.idle_timeout, connect=min(15, svc.idle_timeout))
        # trust_env=False: no proxy and no .netrc from the environment. A redirect is never followed here. One connection for one request.
        async with httpx2.AsyncClient(verify=svc.tls, trust_env=False, proxy=svc.via or None, follow_redirects=False, timeout=limits) as client:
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


async def _read_rest(read, state: dict) -> None:
    """Throw away what the client still sends. Closing with unread data resets the connection, and the client loses the answer."""
    size = 0
    try:
        async with asyncio.timeout(REST_SECONDS):
            while not state["read"] and size < REST_BYTES:
                size += len((await read()).get("body", b""))
    except TimeoutError:
        pass


async def _answer(send, e: Refused) -> None:
    """The whole answer, but not its end: see _read_rest."""
    body = f"凭证代理：{e}\n".encode()
    head = [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode()), (b"connection", b"close")]
    if e.status == 401:
        head.append((b"www-authenticate", b'Basic realm="credential-proxy"'))  # git sends the password of its URL or helper only after this
    if e.status == 429:
        head.append((b"retry-after", b"10"))
    await send({"type": "http.response.start", "status": e.status, "headers": head})
    await send({"type": "http.response.body", "body": body, "more_body": True})


def only_owner_writes(path: Path) -> None:
    """Another user, or the group that may use the proxy, must not change the file. On a mount that is read-only here, nobody next to this process can,
    and the owner is a user of the host."""
    st = os.stat(path)
    if not os.statvfs(path).f_flag & os.ST_RDONLY and (st.st_uid not in (0, os.getuid()) or stat.S_IMODE(st.st_mode) & 0o022):
        raise ValueError(f"{path}：只有运行凭证代理的用户可以修改它。运行 chmod go-w，并核对文件的所有者")


def read(path: Path) -> dict[str, Service]:
    """load() for a running proxy. Whoever can write this file decides where the secrets go, so only the user of the proxy may."""
    only_owner_writes(path)
    services = load(path)
    for ca in {s.ca_file for s in services.values() if s.ca_file}:  # nor who counts as the upstream
        only_owner_writes(Path(ca))
    return services


def _stamp(path: Path, services: dict[str, Service] = {}) -> list:
    out = []
    for f in (path, *sorted({s.ca_file for s in services.values() if s.ca_file})):
        try:
            st = os.stat(f)
            out.append((st.st_mtime_ns, st.st_size, st.st_ino))
        except OSError:
            out.append(None)
    return out


async def follow(app: App, path: Path, seen: list) -> None:
    """Reload on SIGHUP at once, and when the file has changed and then stayed the same for one look: an editor may still be writing."""
    hup, last = asyncio.Event(), seen
    asyncio.get_running_loop().add_signal_handler(signal.SIGHUP, hup.set)
    while True:
        try:
            await asyncio.wait_for(hup.wait(), RELOAD_POLL)
        except asyncio.TimeoutError:
            pass
        now = _stamp(path, app.services)
        if hup.is_set() or (now != seen and now == last):
            hup.clear()
            try:
                await app.reload(path)
            except Exception as e:  # such as a full disk under the log. The next change must still work.
                print(f"换用配置时出错（{type(e).__name__}）", file=sys.stderr, flush=True)
            now = seen = now[:1] + _stamp(path, app.services)[1:]  # the look before the reload: a change during it counts as a new one
        last = now


def server(app: App):
    import uvicorn
    return uvicorn.Server(uvicorn.Config(app, http="h11", ws="none", lifespan="off", log_level="critical", access_log=False, server_header=False,
                                         proxy_headers=False, limit_concurrency=max(256, 2 * app.max_open), timeout_graceful_shutdown=5,
                                         h11_max_incomplete_event_size=65536))  # one read of uvicorn: else the way the network cuts a long address decides the answer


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
    keys, agents = {v["name"]: v for v in vault().listing()}, {a["id"]: a for a in identities().listing()}
    out = []
    for s in services.values():
        v = keys.get(s.secret)
        if not v:
            out.append(f"{s.name}：密钥库中没有 {s.secret}")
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


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("serve")
    x.add_argument("config", type=Path)
    x.add_argument("--port", type=int, default=8797)
    x.add_argument("--socket", type=Path, help="改为监听 Unix 套接字，只服务 --service 一个服务，路径不带服务名。用于 gh 和没有网络的容器")
    x.add_argument("--service", default="")
    x.add_argument("--max-open", type=int, default=32, help="每个 Agent 同时进行的请求数")
    s.add_parser("check", help="检查配置、密钥库授权和 Agent 身份").add_argument("config", type=Path)
    x = s.add_parser("token", help="取得短期令牌。客户端凭证从终端或标准输入读取")
    x.add_argument("agent")
    x.add_argument("--service", action="append", required=True)
    x.add_argument("--user", help="代表用户模式：由本人在终端登录")
    x.add_argument("--ttl", type=int, default=900)

    def run(a) -> int:
        if a.action == "token":
            subject = None
            if a.user:
                reviewers.login(a.user)
                subject = identities().user_token(a.user)
            secret = getpass.getpass("客户端凭证：") if sys.stdin.isatty() else sys.stdin.read().strip()
            print(identities().issue(a.agent, secret, AUDIENCE, [scope(n) for n in a.service], subject, a.ttl))
            return 0
        seen = _stamp(a.config)
        services = (load if a.action == "check" else read)(a.config)
        if a.action == "check":
            print(f"{len(services)} 个服务的规则有效", flush=True)
            for problem in (found := check(services)):
                print(problem)
            print(f"{len(services)} 个服务，{len(found)} 个问题")
            return 2 if found else 0
        if bool(a.socket) != bool(a.service):
            raise ValueError("--socket 和 --service 要一起使用")
        app = App(services, a.service, a.max_open)
        sock = listen(a.port, a.socket)
        sock.listen(1024)  # before the line below tells somebody that it is ready
        print(f"凭证代理 {a.socket or 'http://127.0.0.1:%d/<服务>/' % sock.getsockname()[1]}", flush=True)

        async def serve():
            watch = asyncio.create_task(follow(app, a.config, seen + _stamp(a.config, services)[1:]))
            try:
                await server(app).serve(sockets=[sock])
            finally:
                watch.cancel()
        try:
            asyncio.run(serve())
        except KeyboardInterrupt:
            pass
        return 0
    p.set_defaults(fn=run)
