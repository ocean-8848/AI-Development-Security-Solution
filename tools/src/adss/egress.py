"""K15 egress proxy: default deny, one allowlist per agent, no private addresses, every connection logged.

Plain HTTP and CONNECT. It does not open TLS: it sees host names and byte counts, not content.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import re
import socket
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .store import emit
from .textrules import host_matches

HOST = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$")


@dataclass
class Rule:
    allow: list[str] = field(default_factory=list)     # example.com or *.example.com
    ports: list[int] = field(default_factory=lambda: [80, 443])
    max_up_mb: float = 20                              # bytes sent in one connection
    mode: str = "block"                                # block, or audit while a baseline is collected
    private: list[str] = field(default_factory=list)   # internal hosts that may resolve to private addresses


@dataclass
class Config:
    agents: dict[str, Rule]
    tokens: dict[str, str]                             # proxy password -> agent
    help_text: str = "这个地址不在出站白名单中。需要时，提交 AI 资产变更申请。"

    @classmethod
    def load(cls, path: Path) -> "Config":
        raw = yaml.safe_load(Path(path).read_text("utf-8"))
        agents = {n: Rule(**r) for n, r in raw["agents"].items()}
        for n, r in agents.items():
            if bad := [h for h in r.allow + r.private if not HOST.match(h.removeprefix("*.")) or "." not in h.removeprefix("*.")]:
                raise ValueError(f"{n}：白名单条目无效 {bad}")
            if r.mode not in ("block", "audit"):
                raise ValueError(f"{n}：mode 无效")
        return cls(agents, {str(v): k for k, v in (raw.get("tokens") or {}).items()}, raw.get("help_text", cls.help_text))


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


def public(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_global and not a.is_multicast


async def resolve(rule: Rule, host: str, port: int) -> str:
    """Resolve once and connect to that address. A second lookup could give another answer (DNS rebinding)."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for *_, addr in infos:
        if public(addr[0]) or host_matches(host, rule.private):
            return addr[0]
    raise PermissionError("域名解析到内网地址")


class Proxy:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.server: asyncio.Server | None = None

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        self.server = await asyncio.start_server(self._client, host, port, limit=65536)
        return self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self.server:
            self.server.close()

    def _agent(self, headers: dict[str, str]) -> str | None:
        try:
            kind, _, value = headers.get("proxy-authorization", "").partition(" ")
            user, _, password = base64.b64decode(value, validate=True).decode().partition(":") if kind.lower() == "basic" else ("", "", "")
        except ValueError:
            return None
        agent = self.cfg.tokens.get(password)
        return agent if agent and user in ("", agent) else None

    async def _client(self, r: asyncio.StreamReader, w: asyncio.StreamWriter, rec: dict | None = None) -> None:
        up = down = 0
        agent, host, port, reason, start, note = "", "", 0, None, time.time(), ""
        logged = False
        try:
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 15)
            first, *lines = head.decode("latin-1").split("\r\n")
            method, target, _ = first.split(" ", 2)
            headers = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines if x)}
            agent = self._agent(headers) or ""
            if not agent or agent not in self.cfg.agents:
                w.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="adss"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                return
            logged, rule = True, self.cfg.agents[agent]
            if method == "CONNECT":
                host, _, p = target.rpartition(":")
                port = int(p)
            else:
                u = urlsplit(target)
                if u.scheme != "http" or not u.hostname:
                    raise ValueError("target")
                host, port = u.hostname, u.port or 80
            host = host.lower().rstrip(".")
            from .gate import State
            reason = "Kill Switch 已启用" if State().killed(agent) else decide(rule, host, port)
            if reason and rule.mode == "audit" and reason == "域名不在白名单中":
                note, reason = "audit", None
            if not reason:
                try:
                    ip = await resolve(rule, host, port)
                    ur, uw = await asyncio.wait_for(asyncio.open_connection(ip, port), 15)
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
                uw.write(out.encode("latin-1"))
                up += len(out)

            cap = rule.max_up_mb * 1_000_000

            async def pump(src, dst, sending: bool):
                nonlocal up, down, note
                try:
                    while data := await src.read(65536):
                        if sending:
                            up += len(data)
                            if up > cap:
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
                try:
                    while not State().killed(agent):
                        await asyncio.sleep(KILL_POLL)
                except sqlite3.Error:  # unknown is not "allowed": close the connection
                    pass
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


def register(sub) -> None:
    p = sub.add_parser("egress", help="K15 出站代理")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("serve")
    x.add_argument("config", type=Path)
    x.add_argument("--port", type=int, default=8792)
    s.add_parser("baseline", help="列出 audit 模式中见到的域名").add_argument("agent")

    def run(a) -> int:
        if a.action == "baseline":
            from .store import Audit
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
