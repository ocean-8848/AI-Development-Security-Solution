import asyncio
import base64

import pytest

from execution_isolation import network_egress
from inspection_runtime.state_store import Audit
from tool_gateway import call_gateway


async def _talk(port, raw: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(raw)
    await w.drain()
    w.write_eof()
    return await asyncio.wait_for(r.read(), 5)


# ---------- egress ----------

async def test_proxy_end_to_end(monkeypatch):
    async def origin(r, w):
        head = await r.readuntil(b"\r\n\r\n")
        w.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + head)
        w.close()
    up = await asyncio.start_server(origin, "127.0.0.1", 0)
    op = up.sockets[0].getsockname()[1]

    async def fake(rule, host, port):
        if host == "rebind.example.com":
            return await real(rule, "localhost", port)
        return "127.0.0.1"
    real = network_egress.resolve
    monkeypatch.setattr(network_egress, "resolve", fake)
    px = network_egress.Proxy(network_egress.Config({"bot": network_egress.Rule(["ok.example.com", "rebind.example.com"], [op], max_up_mb=0.001)}, {"pw": "bot"}))
    port = await px.start()
    auth = b"Proxy-Authorization: Basic " + base64.b64encode(b"bot:pw") + b"\r\n"
    get = lambda h, a=auth, extra=b"": f"GET http://{h}:{op}/x HTTP/1.1\r\nHost: evil.com\r\n".encode() + a + extra + b"\r\n"
    ok = await _talk(port, get("ok.example.com"))
    assert b"200 OK" in ok and b"Host: ok.example.com" in ok and b"evil.com" not in ok and b"Proxy-Authorization" not in ok
    assert b"407" in await _talk(port, get("ok.example.com", b""))
    assert "白名单".encode() in await _talk(port, get("evil.com"))
    assert "内网".encode() in await _talk(port, get("rebind.example.com"))
    tunnel = await _talk(port, f"CONNECT ok.example.com:{op} HTTP/1.1\r\n".encode() + auth + b"\r\nhello\r\n\r\n")
    assert b"hello" in tunnel
    with pytest.raises((ConnectionError, AssertionError)):
        assert b"hello" in await _talk(port, f"CONNECT ok.example.com:{op} HTTP/1.1\r\n".encode() + auth + b"\r\n" + b"x" * 5000)
    call_gateway.State().kill("bot", "incident")
    assert b"Kill Switch" in await _talk(port, get("ok.example.com"))
    await asyncio.sleep(0.05)
    log = [e for e in Audit().read() if e["event"] == "egress"]
    assert {e["decision"] for e in log} == {"allow", "deny"} and any(e["reason"] == "upload_limit" for e in log)


async def test_kill_closes_open_tunnels(monkeypatch):
    async def echo(r, w):
        while data := await r.read(100):
            w.write(data)
    up = await asyncio.start_server(echo, "127.0.0.1", 0)
    op = up.sockets[0].getsockname()[1]

    async def fake(rule, host, port):
        return "127.0.0.1"
    monkeypatch.setattr(network_egress, "resolve", fake)
    monkeypatch.setattr(network_egress, "KILL_POLL", 0.05)
    px = network_egress.Proxy(network_egress.Config({"bot": network_egress.Rule(["ok.example.com"], [op])}, {"pw": "bot"}))
    r, w = await asyncio.open_connection("127.0.0.1", await px.start())
    w.write(f"CONNECT ok.example.com:{op} HTTP/1.1\r\nProxy-Authorization: Basic ".encode() + base64.b64encode(b"bot:pw") + b"\r\n\r\n")
    await r.readuntil(b"\r\n\r\n")
    w.write(b"ping")
    assert await asyncio.wait_for(r.read(100), 5) == b"ping"
    await asyncio.sleep(0.2)
    w.write(b"ping")
    assert await asyncio.wait_for(r.read(100), 5) == b"ping", "an open tunnel stays open without a kill"
    call_gateway.State().kill("bot", "incident")
    try:
        assert await asyncio.wait_for(r.read(100), 5) == b""
    except ConnectionError:
        pass
    await asyncio.sleep(0.05)
    assert [e["reason"] for e in Audit().read() if e["event"] == "egress"] == ["kill_switch"]
