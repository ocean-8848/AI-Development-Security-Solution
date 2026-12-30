"""K15 proxy: addresses, login, limits and the stop. Each attack here used to work. The normal use beside it must still pass."""

import asyncio
import base64

import pytest

from execution_control import agent_stop
from execution_isolation import network_egress
from security_policies import outbound_addresses


# ---------- K15 egress proxy ----------

@pytest.mark.parametrize("ip", ["64:ff9b::169.254.169.254", "64:ff9b::10.0.0.1", "64:ff9b:1::a9fe:a9fe", "::ffff:0:169.254.169.254",
                                "2002:a9fe:a9fe::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::169.254.169.254", "fe80::1%en0", "not-an-ip"])
def test_ipv6_transition_addresses_are_not_public(ip):
    assert outbound_addresses.public(ip) is False


@pytest.mark.parametrize("ip", ["8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"])
def test_public_addresses_stay_public(ip):
    assert outbound_addresses.public(ip) is True


def test_empty_password_cannot_log_in(tmp_path):
    with pytest.raises(ValueError):
        network_egress.Config({"ag": network_egress.Rule(["example.com"])}, {"": "ag"})
    px = network_egress.Proxy(network_egress.Config({"ag": network_egress.Rule(["example.com"])}, {"a-long-random-token-1": "ag"}))
    assert px._agent({}) is None and px._agent({"proxy-authorization": "Basic " + base64.b64encode(b"ag:").decode()}) is None
    assert px._agent({"proxy-authorization": "Basic " + base64.b64encode(b"ag:a-long-random-token-1").decode()}) == "ag"


@pytest.mark.parametrize("token", ["", "short", "change-me-1-change-me-1", "env:ADSS_TEST_MISSING"])
def test_weak_or_missing_password_in_config_is_refused(tmp_path, token):
    (tmp_path / "e.yaml").write_text(f"agents: {{ag: {{allow: [x.example.com]}}}}\ntokens: {{ag: '{token}'}}\n")
    with pytest.raises(ValueError):
        network_egress.Config.load(tmp_path / "e.yaml")


def test_password_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("ADSS_TEST_TOKEN", "f3b9c2a17e5d4c08a6b1")
    (tmp_path / "e.yaml").write_text("agents: {ag: {allow: [x.example.com]}}\ntokens: {ag: 'env:ADSS_TEST_TOKEN'}\n")
    assert network_egress.Config.load(tmp_path / "e.yaml").tokens == {"f3b9c2a17e5d4c08a6b1": "ag"}


async def _talk(port, raw: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(raw)
    await w.drain()
    return await asyncio.wait_for(r.read(), 5)


async def test_failed_logins_are_logged_and_limited():
    from inspection_runtime.state_store import Audit
    px = network_egress.Proxy(network_egress.Config({"ag": network_egress.Rule(["ok.example.com"])}, {"a-long-random-token-1": "ag"}))
    port = await px.start()
    bad = b"GET http://ok.example.com/ HTTP/1.1\r\nProxy-Authorization: Basic " + base64.b64encode(b"ag:guess") + b"\r\n\r\n"
    answers = [await _talk(port, bad) for _ in range(network_egress.AUTH_LIMIT + 3)]
    assert b"407" in answers[0] and b"429" in answers[-1]
    await asyncio.sleep(0.05)
    log = [e for e in Audit().read() if e["event"] == "egress_auth_failed"]
    assert len(log) == network_egress.AUTH_LIMIT + 1 and log[-1]["over_limit"]
    await px.stop()


async def test_connection_limit_and_idle_timeout(monkeypatch):
    async def silent(r, w):
        await asyncio.sleep(10)
    up = await asyncio.start_server(silent, "127.0.0.1", 0)
    op = up.sockets[0].getsockname()[1]

    async def fake(rule, host, port):
        return "127.0.0.1"
    monkeypatch.setattr(network_egress, "resolve", fake)
    cfg = network_egress.Config({"ag": network_egress.Rule(["ok.example.com"], [op], max_connections=1)}, {"a-long-random-token-1": "ag"}, idle_timeout=0.3)
    px = network_egress.Proxy(cfg)
    port = await px.start()
    auth = b"Proxy-Authorization: Basic " + base64.b64encode(b"ag:a-long-random-token-1") + b"\r\n"
    r1, w1 = await asyncio.open_connection("127.0.0.1", port)
    w1.write(f"CONNECT ok.example.com:{op} HTTP/1.1\r\n".encode() + auth + b"\r\n")
    assert b"200" in await asyncio.wait_for(r1.readuntil(b"\r\n\r\n"), 5)
    assert b"503" in await _talk(port, f"CONNECT ok.example.com:{op} HTTP/1.1\r\n".encode() + auth + b"\r\n")
    try:
        await asyncio.wait_for(r1.read(), 60)  # the idle tunnel is closed by the proxy. Without that, this waits for ever
    except ConnectionError:
        pass
    for _ in range(600):
        if not px.total:
            break
        await asyncio.sleep(0.05)
    assert px.open["ag"] == 0 and px.total == 0
    await px.stop()
    up.close()


@pytest.mark.parametrize("fails,decision,reason", [("killed", "deny", "代理出错，连接已中断"), ("_sent", "allow", "error")])
async def test_an_error_of_the_proxy_is_not_logged_as_a_normal_connection(monkeypatch, fails, decision, reason):
    """Before a byte has passed, an error is a refusal. After that the log says that the connection broke off. Both times the other side is closed."""
    from inspection_runtime.state_store import Audit
    closed = asyncio.Event()

    async def upstream(r, w):
        w.write(b"hello")
        try:
            await r.read()
        except ConnectionError:
            pass
        closed.set()
        w.close()
    up = await asyncio.start_server(upstream, "127.0.0.1", 0)
    op = up.sockets[0].getsockname()[1]

    async def fake(rule, host, port):
        return "127.0.0.1"
    monkeypatch.setattr(network_egress, "resolve", fake)
    px = network_egress.Proxy(network_egress.Config({"ag": network_egress.Rule(["ok.example.com"], [op])}, {"a-long-random-token-1": "ag"}))
    asked = []

    def broken(*a, **k):
        asked.append(a)
        if fails == "_sent" or len(asked) == 3:  # the third look at the stop switch comes after the connection to the other side
            raise RuntimeError("bug")
        return False
    monkeypatch.setattr(px, fails, broken)
    monkeypatch.setattr(asyncio.get_running_loop(), "call_exception_handler", lambda context: None)
    port = await px.start()
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(f"CONNECT ok.example.com:{op} HTTP/1.1\r\n".encode() + b"Proxy-Authorization: Basic " + base64.b64encode(b"ag:a-long-random-token-1") + b"\r\n\r\n")
    if fails == "_sent":
        await asyncio.wait_for(r.readuntil(b"hello"), 5)
        w.write(b"data")
    await asyncio.wait_for(closed.wait(), 5)
    for _ in range(100):
        if not px.total and (log := [e for e in Audit().read() if e["event"] == "egress"]):
            break
        await asyncio.sleep(0.05)
    assert [(e["decision"], e["reason"]) for e in log] == [(decision, reason)]
    w.close()
    await px.stop()
    up.close()


def test_hourly_upload_limit_spans_connections():
    px = network_egress.Proxy(network_egress.Config({"ag": network_egress.Rule(["ok.example.com"])}, {"a-long-random-token-1": "ag"}))
    assert px._sent("ag", 600_000, 1) and not px._sent("ag", 600_000, 1)


def test_kill_switch_error_counts_as_killed(monkeypatch):
    import sqlite3
    px = network_egress.Proxy(network_egress.Config({"ag": network_egress.Rule(["ok.example.com"])}, {"a-long-random-token-1": "ag"}))

    def broken(self, agent):
        raise sqlite3.OperationalError("locked")
    monkeypatch.setattr(agent_stop.StopControl, "killed", broken)
    assert px.killed("ag", fresh=True) is True


# ---------- Shared state, SIEM grouping and ingest, egress header bytes ----------

def test_hourly_limit_is_shared_by_proxy_instances():
    cfg = network_egress.Config({"ag": network_egress.Rule(["ok.example.com"])}, {"a-long-random-token-1": "ag"})
    a, b = network_egress.Proxy(cfg), network_egress.Proxy(cfg)
    assert a._sent("ag", 600_000, 1)
    assert not b._sent("ag", 600_000, 1)  # the second instance sees what the first one sent


def test_hourly_limit_fails_closed_without_the_database(monkeypatch):
    px = network_egress.Proxy(network_egress.Config({"ag": network_egress.Rule(["ok.example.com"])}, {"a-long-random-token-1": "ag"}))

    def broken(*a, **k):
        raise RuntimeError("down")
    monkeypatch.setattr(network_egress, "db", broken)
    assert not px._sent("ag", network_egress.HOUR_FLUSH, 1)
