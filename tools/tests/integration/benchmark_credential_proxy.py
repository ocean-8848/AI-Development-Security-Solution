"""Load on the K15 credential proxy: `python tests/integration/benchmark_credential_proxy.py [seconds] [parallel ...]`. Not a test, pytest does not collect it.

Three processes on one machine: a small HTTPS server, `execution-isolation credential-proxy serve`, and this client. The client opens a new connection for each request, both directly to the HTTPS server and through the proxy.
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
    tmp = Path(tempfile.mkdtemp(prefix="credential-proxy-benchmark-"))
    os.environ |= {"ADSS_HOME": str(tmp / "adss"), "HOME": str(tmp)}
    from ai_asset_registry import asset_intake
    from conftest import CARD
    from credential_management import credential_vault
    from execution_isolation import credential_proxy
    from nonhuman_identity import agent_identities
    from tool_testing import https_service, people
    people.reviewers._somebody_here = lambda roles: "operator"  # nobody sits at a terminal: as in the fixture `isolated`
    cert, key = https_service.certificate(tmp)
    ctx = ssl.create_default_context(cafile=str(cert))
    up = subprocess.Popen([sys.executable, __file__, "--upstream", str(cert), str(key)], stdout=subprocess.PIPE, text=True)
    procs = [up]
    try:
        port = int(up.stdout.readline())
        credential_vault.put("bench/api", SECRET, [credential_proxy.AUDIENCE])
        for pid, role in (("sec", "security"), ("dev", "employee")):
            people.seed(pid, pid, role, "010-1", "correct horse battery")
        asset_intake.approve(asset_intake.add(CARD), "sec")
        token = agent_identities.issue("coder", agent_identities.create("coder", "coder", "dev", {credential_proxy.AUDIENCE: ["use:api"]}, "service"), credential_proxy.AUDIENCE, ["use:api"], ttl=3600)
        cfg = tmp / "cp.yaml"
        svc = {"upstream": f"https://localhost:{port}", "secret": "vault://bench/api", "private": True, "ca_file": str(cert),
               "agents": {"coder": [{"methods": ["GET"], "path": "/api/*"}]}, "limits": {"per_minute": 10_000_000}}
        cfg.write_text(yaml.safe_dump({"services": {"api": svc}}))
        cfg.chmod(0o600)
        px = subprocess.Popen([sys.executable, "-c", "from execution_isolation.cli import main; main()", "credential-proxy", "serve", str(cfg), "--port", "0", "--max-open", "256"], stdout=subprocess.PIPE, text=True)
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
