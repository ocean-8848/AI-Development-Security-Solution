"""The gateway state moves from gate.db into the shared database. A stopped agent must stay stopped on the way."""
import asyncio
import base64
import sqlite3

from execution_control import agent_stop
from execution_isolation import network_egress


async def test_open_tunnel_closes_when_the_switch_cannot_be_read(monkeypatch):
    async def echo(r, w):
        while data := await r.read(100):
            w.write(data)
    up = await asyncio.start_server(echo, "127.0.0.1", 0)
    op = up.sockets[0].getsockname()[1]

    async def local(rule, host, port):
        return "127.0.0.1"
    monkeypatch.setattr(network_egress, "resolve", local)
    monkeypatch.setattr(network_egress, "KILL_POLL", 0.05)
    px = network_egress.Proxy(network_egress.Config({"bot": network_egress.Rule(["ok.example.com"], [op])}, {"pw": "bot"}))
    r, w = await asyncio.open_connection("127.0.0.1", await px.start())
    w.write(f"CONNECT ok.example.com:{op} HTTP/1.1\r\nProxy-Authorization: Basic ".encode() + base64.b64encode(b"bot:pw") + b"\r\n\r\n")
    await r.readuntil(b"\r\n\r\n")

    def broken(self, agent):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(agent_stop.StopControl, "killed", broken)
    try:
        assert await asyncio.wait_for(r.read(100), 5) == b""
    except ConnectionError:
        pass
