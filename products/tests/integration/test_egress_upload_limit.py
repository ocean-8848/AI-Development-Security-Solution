"""K15 and K16: the headers of plain HTTP count against the hourly limit, and the detection sees it. Each attack here used to work. The normal use beside it must still pass."""

import asyncio
import base64

from execution_isolation import network_egress
from incident_response import event_detection
from inspection_runtime.state_store import Audit


rule = lambda rid: next(r for r in event_detection.load() if r["id"] == rid)


async def _upstream():
    got = []

    async def serve(r, w):
        got.append(await r.read(1_000_000))
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        w.close()
    s = await asyncio.start_server(serve, "127.0.0.1", 0)
    return s, s.sockets[0].getsockname()[1], got


async def _ask(port, raw: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(raw)
    await w.drain()
    w.write_eof()
    return await asyncio.wait_for(r.read(), 5)


# ---------- Shared state, SIEM grouping and ingest, egress header bytes ----------

async def test_plain_http_headers_count_against_the_hourly_limit(monkeypatch):
    up, op, got = await _upstream()

    async def fake(rule, host, port):
        return "127.0.0.1"
    monkeypatch.setattr(network_egress, "resolve", fake)
    px = network_egress.Proxy(network_egress.Config({"ag": network_egress.Rule(["ok.example.com"], [op], max_up_mb_hour=0.004)}, {"a-long-random-token-1": "ag"}))
    port = await px.start()
    auth = b"Proxy-Authorization: Basic " + base64.b64encode(b"ag:a-long-random-token-1") + b"\r\n"
    big = b"X-Data: " + b"a" * 3000 + b"\r\n"
    first = await _ask(port, f"GET http://ok.example.com:{op}/ HTTP/1.1\r\n".encode() + auth + big + b"\r\n")
    second = await _ask(port, f"GET http://ok.example.com:{op}/ HTTP/1.1\r\n".encode() + auth + big + b"\r\n")
    assert b"200" in first and b"403" in second and [bool(g) for g in got] in ([True], [True, False])  # the second request never reached it
    await asyncio.sleep(0.05)
    log = [e for e in Audit().read() if e["event"] == "egress"]
    assert log[0]["bytes_up"] > 3000 and log[-1]["decision"] == "deny" and "上传" in log[-1]["reason"]
    await px.stop()
    up.close()
