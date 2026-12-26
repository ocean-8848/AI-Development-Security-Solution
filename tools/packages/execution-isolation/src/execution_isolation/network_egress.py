"""K15 egress proxy: default deny, one allowlist per agent, no private addresses, every connection logged.

Plain HTTP and CONNECT. It does not open TLS: it sees host names and byte counts, not content.
"""
from __future__ import annotations

import asyncio
import base64
import hmac
import ipaddress
import os
import re
import socket
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


from execution_control.agent_stop import StopControl
from inspection_runtime import config_files
from inspection_runtime.state_store import db, emit
from security_policies.text_security import host_matches

HOST = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$")


@dataclass
class Rule:
    allow: list[str] = field(default_factory=list)     # example.com or *.example.com
    ports: list[int] = field(default_factory=lambda: [80, 443])
    max_up_mb: float = 20                              # bytes sent in one connection
    max_up_mb_hour: float = 200                        # bytes sent by this agent in one hour, all connections together
    max_connections: int = 64                          # open connections of this agent at once
    mode: str = "block"                                # block, or audit while a baseline is collected
    private: list[str] = field(default_factory=list)   # internal hosts that may resolve to private addresses


@dataclass
class Config:
    agents: dict[str, Rule]
    tokens: dict[str, str]                             # proxy password -> agent
    help_text: str = "这个地址不在出站白名单中。需要时，提交 AI 资产变更申请。"
    max_connections: int = 512                         # open connections of all agents at once
    idle_timeout: float = 300                          # seconds without data before a connection is closed

    def __post_init__(self):
        if any(not isinstance(p, str) or not p for p in self.tokens):
            raise ValueError("代理密码不能为空")  # an empty password would let a request without credentials in

    @classmethod
    @config_files.named
    def load(cls, path: Path) -> "Config":
        raw = config_files.mapping(path)
        if unknown := set(raw) - {"agents", "tokens", "help_text", "max_connections", "idle_timeout"}:
            raise ValueError(f"未知字段：{sorted(unknown)}")
        agents = {n: Rule(**r) for n, r in raw["agents"].items()}
        for n, r in agents.items():
            if bad := [h for h in r.allow + r.private if not HOST.match(h.removeprefix("*.")) or "." not in h.removeprefix("*.")]:
                raise ValueError(f"{n}：白名单条目无效 {bad}")
            if r.mode not in ("block", "audit"):
                raise ValueError(f"{n}：mode 无效")
        tokens = {}
        for agent, value in (raw.get("tokens") or {}).items():
            value = str(value or "")
            if value.startswith("env:"):  # keep the password out of the file: env:NAME reads it from the environment
                value = os.environ.get(value[4:], "")
            if len(value) < 16 or re.search(r"(?i)change-?me|example|password", value):
                raise ValueError(f"{agent}：代理密码为空、少于 16 个字符或是示例值。用 env:变量名 读取随机生成的密码")
            if value in tokens:
                raise ValueError(f"{agent}：与 {tokens[value]} 使用同一个代理密码")
            tokens[value] = agent
        if unknown := set(tokens.values()) - set(agents):
            raise ValueError(f"代理密码属于未登记的 Agent：{sorted(unknown)}")
        return cls(agents, tokens, raw.get("help_text", cls.help_text), int(raw.get("max_connections", 512)), float(raw.get("idle_timeout", 300)))


def decide(rule: Rule, host: str, port: int) -> str | None:
    """Return the reason to refuse, or None. An IP address as host is always refused."""
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host.strip("[]"))
        return "不允许直接使用 IP 地址"
    except ValueError:
        pass
    if not HOST.match(host):
        return "域名无效"
    if port not in rule.ports:
        return f"端口 {port} 不允许"
    if not host_matches(host, rule.allow + rule.private):
        return "域名不在白名单中"
    return None


KILL_POLL = 1.0  # seconds between checks of the kill switch while a connection is open


# IPv6 ranges that carry or reach an IPv4 address (NAT64, SIIT, 6to4, Teredo, IPv4-compatible) or that are not routed.
# Python counts some of them as global, so 64:ff9b::169.254.169.254 would reach the metadata service through a NAT64 gateway.
_IPV6_REFUSED = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "::ffff:0:0:0/96", "::/96", "2002::/16", "2001::/32",
                                                    "100::/64", "2001:db8::/32", "fec0::/10", "3fff::/20", "5f00::/16")]


def public(ip: str) -> bool:
    """Only an address on the public internet. Anything that cannot be read, or that may lead back inside, is refused."""
    if "%" in ip:  # a zone index names a local interface
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6:
        if a.ipv4_mapped:
            a = a.ipv4_mapped
        elif any(a in n for n in _IPV6_REFUSED):
            return False
    return a.is_global and not (a.is_multicast or a.is_private or a.is_reserved or a.is_link_local or a.is_loopback or a.is_unspecified)


async def resolve(rule: Rule, host: str, port: int) -> str:
    """Resolve once and connect to that address. A second lookup could give another answer (DNS rebinding).

    A name can have an IPv6 address on a network without IPv6. So with both families, take the first address that answers."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = [addr[0] for *_, addr in infos if public(addr[0]) or host_matches(host, rule.private)]
    if len({":" in ip for ip in ips}) == 2:
        for ip in (next(i for i in ips if ":" in i), next(i for i in ips if ":" not in i)):
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), 3)
            except (OSError, asyncio.TimeoutError):
                continue
            w.close()
            return ip
    if ips:
        return ips[0]
    raise PermissionError("域名解析到内网地址")


HOUR_SCHEMA = "CREATE TABLE IF NOT EXISTS egress_hour(agent TEXT, hour INTEGER, bytes INTEGER, PRIMARY KEY(agent, hour))"
HOUR_FLUSH = 262_144  # bytes one proxy process may send before it adds them to the shared count; bounds the overshoot per instance
AUTH_WINDOW, AUTH_LIMIT = 60.0, 20  # failed logins from one address in a minute before it is refused outright

STOPPED = "Kill Switch 已启用，或无法确认它的状态"


class Proxy:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.server: asyncio.Server | None = None
        self.open: dict[str, int] = {}                        # agent -> open connections
        self.total = 0
        self.hour: dict[str, tuple[int, int, int]] = {}       # agent -> (clock hour, shared total last read, bytes not yet added)
        self.failures: dict[str, list[float]] = {}            # peer address -> times of failed logins
        self.kill_cache: dict[str, tuple[float, bool]] = {}   # agent -> (checked at, killed): one database read a second, shared

    def killed(self, agent: str, fresh: bool = False) -> bool:
        """Kill switch. Open connections share one read a second; a new connection reads it fresh.
        A database error counts as killed (default deny)."""
        at, value = self.kill_cache.get(agent, (0.0, False))
        if fresh or time.time() - at >= KILL_POLL:
            try:
                value = bool(StopControl().killed(agent))
            except sqlite3.Error:
                value = True
            self.kill_cache[agent] = (time.time(), value)
        return value

    @staticmethod
    def _begin(agent: str) -> str:
        """Register the connection. "" when that is not possible: the connection is refused then (default deny)."""
        try:
            return StopControl().begin(agent, "出站连接")
        except sqlite3.Error:
            return ""

    @staticmethod
    def _end(running: str) -> None:
        try:
            StopControl().end(running)
        except sqlite3.Error:  # the entry stays, so a stop is not reported as confirmed: the safe side
            pass

    def _sent(self, agent: str, n: int, limit_mb: float) -> bool:
        """Count bytes sent in the current clock hour. False once the agent is over its hourly limit.

        The count lives in the shared database, so every proxy instance on the host adds to the same total. A process
        adds its bytes at least every HOUR_FLUSH bytes, and whenever its own view says the limit is reached.
        A database error counts as over the limit (default deny)."""
        hour = int(time.time() // 3600)
        at, shared, pending = self.hour.get(agent, (hour, 0, 0))
        if at != hour:
            shared, pending = 0, 0
        pending += n
        limit = limit_mb * 1_000_000
        if pending >= HOUR_FLUSH or shared + pending > limit:
            try:
                with db(HOUR_SCHEMA) as c:
                    c.execute("INSERT INTO egress_hour VALUES(?,?,?) ON CONFLICT(agent, hour) DO UPDATE SET bytes = bytes + excluded.bytes",
                              (agent, hour, pending))
                    shared = c.execute("SELECT bytes FROM egress_hour WHERE agent=? AND hour=?", (agent, hour)).fetchone()[0]
                    c.execute("DELETE FROM egress_hour WHERE hour < ?", (hour - 1,))
                pending = 0
            except (sqlite3.Error, OSError, RuntimeError):
                self.hour[agent] = (hour, shared, pending)
                return False
        self.hour[agent] = (hour, shared, pending)
        return shared + pending <= limit

    def _auth_failed(self, peer: str) -> bool:
        """Record a failed login. True when this address is over the limit and the attempt is not logged again."""
        now = time.time()
        times = [t for t in self.failures.get(peer, []) if now - t < AUTH_WINDOW] + [now]
        self.failures[peer] = times[-AUTH_LIMIT * 2:]
        if len(self.failures) > 10_000:  # bound the memory an attacker can use with many addresses
            self.failures = {k: v for k, v in self.failures.items() if now - v[-1] < AUTH_WINDOW}
        return len(times) > AUTH_LIMIT

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        self.server = await asyncio.start_server(self.serve_client, host, port, limit=65536)
        return self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self.server:
            self.server.close()

    def _agent(self, headers: dict[str, str]) -> str | None:
        try:
            kind, _, value = headers.get("proxy-authorization", "").partition(" ")
            user, _, password = base64.b64decode(value.strip(), validate=True).decode().partition(":") if kind.lower() == "basic" else ("", "", "")
        except ValueError:
            return None
        if not password:
            return None
        agent = None
        for token, name in self.cfg.tokens.items():  # compare every token in constant time
            if hmac.compare_digest(token.encode(), password.encode()):
                agent = name
        return agent if agent and user in ("", agent) else None

    async def serve_client(self, r: asyncio.StreamReader, w: asyncio.StreamWriter, rec: dict | None = None) -> None:
        """One connection. A subclass may wrap it, as the sandbox does to keep the request: `rec` is filled with what was decided.
        It must call super().serve_client(), which makes the decision."""
        await self._client(r, w, rec)

    async def _client(self, r: asyncio.StreamReader, w: asyncio.StreamWriter, rec: dict | None = None) -> None:
        up = down = 0
        agent, host, port, reason, start, note = "", "", 0, None, time.time(), ""
        logged, counted, running = False, False, ""
        peer = str((w.get_extra_info("peername") or ("?",))[0])
        try:
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 15)
            if re.search(rb"[\r\n\0]", head.replace(b"\r\n", b"")):
                raise ValueError("head")  # a lone CR or LF ends a line for some servers: it would carry a second Host header past the check
            first, *lines = head.decode("latin-1").split("\r\n")
            method, target, _ = first.split(" ", 2)
            headers = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines if x)}
            agent = self._agent(headers) or ""
            if not agent or agent not in self.cfg.agents:
                over = self._auth_failed(peer)
                if not over or len(self.failures[peer]) == AUTH_LIMIT + 1:  # log each failure, and the first refusal of a flood once
                    emit("egress_auth_failed", "egress", peer=peer, target=target[:200], over_limit=over,
                         has_credentials="proxy-authorization" in headers)
                w.write(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" if over else
                        b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="adss"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                return
            logged, rule = True, self.cfg.agents[agent]
            if self.total >= self.cfg.max_connections or self.open.get(agent, 0) >= rule.max_connections:
                reason = "并发连接超过上限"
                w.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            counted = True
            self.total += 1
            self.open[agent] = self.open.get(agent, 0) + 1
            if method == "CONNECT":
                host, _, p = target.rpartition(":")
                port = int(p)
            else:
                u = urlsplit(target)
                if u.scheme != "http" or not u.hostname:
                    raise ValueError("target")
                host, port = u.hostname, u.port or 80
            host = host.lower().rstrip(".")
            running = self._begin(agent)  # before the kill switch is read (AGT-23)
            reason = STOPPED if not running or self.killed(agent, fresh=True) else decide(rule, host, port)
            if reason and rule.mode == "audit" and reason == "域名不在白名单中":
                note, reason = "audit", None
            if not reason:
                try:
                    ip = await resolve(rule, host, port)
                    if self.killed(agent, fresh=True):  # the name server may have taken its time
                        raise PermissionError(STOPPED)
                    ur, uw = await asyncio.wait_for(asyncio.open_connection(ip, port), 15)
                    if self.killed(agent, fresh=True):  # and so may the other side; nothing was sent yet
                        uw.transport.abort()
                        raise PermissionError(STOPPED)
                except PermissionError as e:
                    reason = str(e)
                except (OSError, asyncio.TimeoutError):
                    reason = "无法连接"
            if reason:
                body = f"ADSS 出站代理：{reason}。{self.cfg.help_text}\n".encode()
                w.write(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                return
            if method == "CONNECT":
                w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:  # one request per connection; the Host header always names the host that was checked
                u = urlsplit(target)
                keep = [x for x in lines if x and x.partition(":")[0].strip().lower() not in ("proxy-authorization", "proxy-connection", "connection", "host")]
                out = "\r\n".join([f"{method} {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.1",
                                   f"Host: {host}{'' if port == 80 else f':{port}'}", "Connection: close", *keep]) + "\r\n\r\n"
            cap = rule.max_up_mb * 1_000_000
            if method != "CONNECT":
                # The request line and headers leave the machine too, so they count against both limits before they are sent.
                sent = out.encode("latin-1")
                up += len(sent)
                if up > cap or not self._sent(agent, len(sent), rule.max_up_mb_hour):
                    note, reason = "upload_limit", "上传超过上限"
                    uw.close()
                    w.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    return
                uw.write(sent)

            active = time.monotonic()

            async def pump(src, dst, sending: bool):
                nonlocal up, down, note, active
                try:
                    while True:
                        try:
                            data = await asyncio.wait_for(src.read(65536), max(0.01, active + self.cfg.idle_timeout - time.monotonic()))
                            active = time.monotonic()
                        except asyncio.TimeoutError:
                            if time.monotonic() - active < self.cfg.idle_timeout:
                                continue  # this direction is silent, the other is not: a long download is not idle
                            note = note or "idle_timeout"
                            uw.transport.abort()
                            w.transport.abort()
                            break
                        if not data:
                            break
                        if sending:
                            up += len(data)
                            if up > cap or not self._sent(agent, len(data), rule.max_up_mb_hour):
                                note = "upload_limit"
                                break
                        else:
                            down += len(data)
                        dst.write(data)
                        await dst.drain()
                except (OSError, asyncio.IncompleteReadError):
                    pass
                finally:
                    if note in ("upload_limit", "kill_switch"):
                        uw.transport.abort()
                        w.transport.abort()
                    elif dst.can_write_eof():
                        try:
                            dst.write_eof()
                        except OSError:
                            pass

            async def watch():
                nonlocal note
                while not self.killed(agent):  # a database error counts as killed
                    await asyncio.sleep(KILL_POLL)
                note = "kill_switch"
                uw.transport.abort()
                w.transport.abort()
            guard = asyncio.create_task(watch())
            try:
                await asyncio.gather(pump(r, uw, True), pump(ur, w, False))
            finally:
                guard.cancel()
            uw.close()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError, ConnectionError):
            reason = reason or "请求无效"
        finally:
            if running:
                self._end(running)
            if counted:
                self.total -= 1
                self.open[agent] -= 1
            if logged:
                e = {"agent": agent, "host": host, "port": port, "decision": "deny" if reason else "allow", "reason": reason or note, "bytes_up": up,
                     "bytes_down": down}
                emit("egress", "egress", **e, latency_ms=round((time.time() - start) * 1000))
                if rec is not None:
                    rec.update(e)
            w.close()


def baseline(events: list[dict], agent: str) -> list[str]:
    """Hosts seen in audit mode: the draft of an allowlist, for a person to shorten."""
    return sorted({e["host"] for e in events if e.get("event") == "egress" and e.get("agent") == agent and e.get("reason") == "audit"})


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("serve")
    x.add_argument("config", type=Path)
    x.add_argument("--port", type=int, default=8792)
    s.add_parser("baseline", help="列出 audit 模式中见到的域名").add_argument("agent")

    def run(a) -> int:
        if a.action == "baseline":
            from inspection_runtime.state_store import Audit
            print("\n".join(baseline(Audit().read(), a.agent)))
            return 0

        async def go():
            px = Proxy(Config.load(a.config))
            print(f"出站代理 127.0.0.1:{await px.start(port=a.port)}")
            await px.server.serve_forever()
        try:
            asyncio.run(go())
        except KeyboardInterrupt:
            pass
        return 0
    p.set_defaults(fn=run)
