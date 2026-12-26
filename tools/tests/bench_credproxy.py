"""Load on the K15 credential proxy: `python tests/bench_credproxy.py [seconds] [parallel ...]`. Not a test, pytest does not collect it.

Four processes on one machine: a small HTTPS server, `adss cred-proxy serve`, this client, and with --vault a HashiCorp Vault dev server
(ADSS_TEST_VAULT). The client opens a new connection for each request, both directly to the HTTPS server and through the proxy.
"""
import asyncio
import os
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]
SECRET = "bench+credential/for-the-test-0001"
BODY = b'{"ok": true}' + b" " * 1012


async def upstream(cert: str, key: str) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)

    async def one(r, w):
        try:
            head = await r.readuntil(b"\r\n\r\n")
            ok = SECRET.encode() in head
            w.write(b"HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (b"200 OK" if ok else b"403 No", len(BODY)) + BODY)
            await w.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        w.close()
    s = await asyncio.start_server(one, "127.0.0.1", 0, ssl=ctx, backlog=1024)
    print(s.sockets[0].getsockname()[1], flush=True)
    await s.serve_forever()


async def load(port: int, head: bytes, parallel: int, seconds: float, ctx=None) -> tuple[list[float], dict]:
    times, status, end = [], {}, time.monotonic() + seconds

    async def one():
        while time.monotonic() < end:
            t = time.monotonic()
            try:
                r, w = await asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname="localhost" if ctx else None)
                w.write(head)
                got = (await asyncio.wait_for(r.read(), 30))[9:12].decode()
                w.close()
            except (OSError, asyncio.TimeoutError) as e:
                got = type(e).__name__
            status[got] = status.get(got, 0) + 1
            times.append(time.monotonic() - t)
    await asyncio.gather(*(one() for _ in range(parallel)))
    return sorted(times), status


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    seconds, levels = float(args[0]) if args else 10, [int(x) for x in args[1:]] or [1, 50, 200]
    tmp = Path(tempfile.mkdtemp(prefix="adss-bench-"))
    os.environ |= {"ADSS_HOME": str(tmp / "adss"), "HOME": str(tmp)}
    from adss import assets, credproxy, identity, people, secretstore
    from test_credproxy import _cert
    from test_governance import CARD
    cert, key = _cert(tmp)
    ctx = ssl.create_default_context(cafile=str(cert))
    up = subprocess.Popen([sys.executable, __file__, "--upstream", str(cert), str(key)], stdout=subprocess.PIPE, text=True)
    vault = None
    procs = [up]
    try:
        port = int(up.stdout.readline())
        if "--vault" in sys.argv:
            from test_vaultbackend import RealVault
            vault = RealVault(tmp)
            procs.append(vault.p)
            vault.write("bench", {"token": SECRET})
            vault.configure()
            from adss import vaultbackend
            vaultbackend.link("bench/api", "bench", "token", [credproxy.AUDIENCE])
        else:
            secretstore.put("bench/api", SECRET, [credproxy.AUDIENCE])
        for pid, role in (("sec", "security"), ("dev", "employee")):
            people.add(pid, pid, role, "010-1", "correct horse battery")
        assets.approve(assets.add({**CARD, "name": "coder"}), "sec")
        token = identity.issue("coder", identity.create("coder", "coder", "dev", {credproxy.AUDIENCE: ["use:api"]}, "service"), credproxy.AUDIENCE, ["use:api"], ttl=3600)
        cfg = tmp / "cp.yaml"
        svc = {"upstream": f"https://localhost:{port}", "secret": "vault://bench/api", "private": True, "ca_file": str(cert),
               "agents": {"coder": [{"methods": ["GET"], "path": "/api/*"}]}}
        if "limits" in credproxy._FIELDS:
            svc["limits"] = {"per_minute": 10_000_000}
        cfg.write_text(yaml.safe_dump({"services": {"api": svc}}))
        cfg.chmod(0o600)
        px = subprocess.Popen([sys.executable, "-m", "adss.cli", "cred-proxy", "serve", str(cfg), "--port", "0", *(["--max-open", "256"] if "limits" in credproxy._FIELDS else [])], stdout=subprocess.PIPE, text=True)
        procs.append(px)
        pport = int(px.stdout.readline().split("127.0.0.1:")[1].split("/")[0])
        print(f"CPU {os.cpu_count()}，每次 {seconds:.0f} 秒，毫秒")
        for n in levels:
            for name, args in (("直连", (port, f"GET /api/ok HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {SECRET}\r\n\r\n".encode(), n, seconds, ctx)),
                               ("代理", (pport, f"GET /api/api/ok HTTP/1.1\r\nHost: localhost\r\nX-ADSS-Token: {token}\r\n\r\n".encode(), n, seconds))):
                t, status = asyncio.run(load(*args))
                q = lambda p: t[min(len(t) - 1, int(len(t) * p))] * 1000
                print(f"并发 {n:>3} {name}：{len(t) / seconds:7.0f} 次/秒  p50 {q(.5):7.1f}  p95 {q(.95):7.1f}  p99 {q(.99):7.1f}  {status}", flush=True)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(10)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--upstream"]:
        asyncio.run(upstream(*sys.argv[2:4]))
    else:
        main()
