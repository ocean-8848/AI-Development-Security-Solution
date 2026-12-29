"""K15 where a connection may go: the names on a list, and no private address behind them. For every proxy that connects for an agent."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass, field

from .text_security import host_matches

HOST = re.compile(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$")


@dataclass
class Hosts:
    allow: list[str] = field(default_factory=list)     # example.com or *.example.com
    ports: list[int] = field(default_factory=lambda: [80, 443])
    private: list[str] = field(default_factory=list, kw_only=True)   # internal hosts that may resolve to private addresses


def decide(rule: Hosts, host: str, port: int) -> str | None:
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


async def resolve(rule: Hosts, host: str, port: int) -> str:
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
