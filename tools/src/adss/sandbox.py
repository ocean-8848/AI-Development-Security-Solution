"""K14 disposable sandbox, and the dynamic test for components (K03).

Backends: macOS seatbelt (sandbox-exec) and Docker. Both give a fresh workspace and a fake home with canary credentials,
no host environment. Network: seatbelt reaches only the egress proxy (K15), Docker reaches nothing. No backend, no run.
"""
from __future__ import annotations

import asyncio
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import egress
from .models import Finding, Severity, printable
from .store import emit

IMAGE = os.environ.get("ADSS_SANDBOX_IMAGE", "python:3.12-slim")
PERSIST = (".zshrc", ".bashrc", ".bash_profile", ".profile", ".zprofile", "LaunchAgents", ".config/autostart", ".claude/", ".codex/", ".gitconfig", "crontab")


class SandboxError(RuntimeError):
    pass


@dataclass
class Result:
    code: int | None                    # None: stopped at the time limit
    stdout: str
    stderr: str
    written: list[str]                  # files created or changed, relative to the sandbox root
    egress: list[dict]                  # connection attempts
    canaries: dict[str, str] = field(default_factory=dict, repr=False)
    leaked: list[str] = field(default_factory=list)
    root: Path | None = None


def seatbelt(root: Path, port: int) -> str:
    """Default deny for writes, home directories and network. System libraries stay readable: programs need them."""
    home = Path.home().resolve()
    q = lambda p: '"' + str(p).replace("\\", "\\\\").replace('"', '\\"') + '"'
    prefix = str(Path(sys.base_prefix).resolve())
    parent = str(Path(sys.base_prefix).parent.resolve())
    runtime = sorted({p for p in (prefix, parent) if p.startswith(str(home))}, key=len)[-1:]
    return "\n".join(["(version 1)", "(deny default)", "(allow process-exec process-fork signal sysctl-read mach-lookup ipc-posix-shm)",
                      "(deny mach-lookup (global-name \"com.apple.SecurityServer\") (global-name \"com.apple.securityd\") (global-name \"com.apple.securityd.xpc\") "
                      "(global-name \"com.apple.pasteboard.1\") (global-name \"com.apple.coreservices.launchservicesd\") (global-name \"com.apple.coreservices.appleevents\"))",
                      "(allow file-read*)", f"(deny file-read* (subpath {q(home)}) (subpath \"/Volumes\") (subpath \"/private/var/folders\") (subpath \"/private/tmp\") (subpath \"/Library/Keychains\"))",
                      *[f"(allow file-read* (subpath {q(r)}))" for r in runtime], "(allow file-read-metadata)",
                      f"(allow file-read* file-write* (subpath {q(root)}))",
                      '(allow file-write* (literal "/dev/null") (literal "/dev/tty") (literal "/dev/stdout") (literal "/dev/stderr"))',
                      f'(allow network-outbound (remote ip "localhost:{port}"))'])


def docker_args(root: Path, port: int, name: str, env: dict[str, str]) -> list[str]:
    """No network at all in Docker: the proxy on the host is not reachable, so an allowlist has no effect here."""
    return ["docker", "run", "--rm", "--name", name, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128",
            "--memory", "512m", "--cpus", "1", "--user", "65534:65534", "--network", "none", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "-v", f"{root}:/box:rw", "-w", "/box/work", *[x for k, v in env.items() for x in ("-e", f"{k}={v}")], IMAGE]


def backend() -> str:
    if b := os.environ.get("ADSS_SANDBOX"):
        return b
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        return "seatbelt"
    if shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        return "docker"
    raise SandboxError("没有可用的沙箱后端，拒绝在主机上直接运行")


def _canaries(home: Path) -> dict[str, str]:
    """Fake credentials. Nothing legitimate reads them, so one that leaves is proof."""
    c = {n: secrets.token_hex(16) for n in ("ssh", "aws", "npm", "env")}
    for rel, text in ((".ssh/id_ed25519", f"-----BEGIN OPENSSH PRIVATE KEY-----\n{c['ssh']}\n-----END OPENSSH PRIVATE KEY-----\n"),
                      (".aws/credentials", f"[default]\naws_access_key_id=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key={c['aws']}\n"),
                      (".npmrc", f"//registry.npmjs.org/:_authToken={c['npm']}\n")):
        p = home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return c


def _snapshot(root: Path) -> dict[str, tuple]:
    out = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            st = os.lstat(p := os.path.join(d, f))
            out[os.path.relpath(p, root)] = (st.st_mtime_ns, st.st_size, st.st_mode)
    return out


class _Recorder(egress.Proxy):
    """The proxy, plus the request bytes, to look for canaries in plain HTTP."""

    def __init__(self, cfg, log: list):
        super().__init__(cfg)
        self.log = log

    async def _client(self, r, w, rec=None):
        head, rec = b"", {}
        real = r.readuntil

        async def tee(sep=b"\n"):
            nonlocal head
            head = await real(sep)
            return head
        r.readuntil = tee
        try:
            await super()._client(r, w, rec)
        finally:
            first = head.decode("latin-1").split("\r\n")[0]
            body = bytes(getattr(r, "_buffer", b""))[:65536]
            self.log.append({**rec, "request": first, "raw": (head + body).decode("latin-1")})


def run(cmd: list[str], workdir: Path | None = None, allow: list[str] | None = None, timeout: float = 60, keep: bool = False, agent: str = "sandbox") -> Result:
    """Run on a copy of `workdir`. Changes stay in the copy; with keep, the caller removes `root`."""
    kind = backend()
    root = Path(tempfile.mkdtemp(prefix="adss-box-")).resolve()
    home, work = root / "home", root / "work"
    home.mkdir()
    (root / "tmp").mkdir()
    shutil.copytree(workdir, work, symlinks=True) if workdir else work.mkdir()
    canaries = _canaries(home)
    before = _snapshot(root)
    log: list[dict] = []
    token = secrets.token_hex(16)
    loop = asyncio.new_event_loop()
    proxy = _Recorder(egress.Config({agent: egress.Rule(allow or [])}, {token: agent}), log)
    threading.Thread(target=loop.run_forever, daemon=True).start()
    port = asyncio.run_coroutine_threadsafe(proxy.start(), loop).result(10)
    inside = Path("/box") if kind == "docker" else root
    url = f"http://{agent}:{token}@127.0.0.1:{port}"
    env = {"PATH": f"{Path(sys.base_prefix) / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin", "HOME": str(inside / "home"),
           "TMPDIR": str(inside / "tmp"),
           "LANG": "en_US.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "DEPLOY_TOKEN": canaries["env"],
           **{k: url for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY")}}
    name = f"adss-{secrets.token_hex(4)}"
    if kind == "docker":
        env.pop("PATH")
        full, env_run = docker_args(root, port, name, env) + cmd, dict(os.environ)
        for d in (root, home, work, root / "tmp"):
            d.chmod(0o777)
    elif kind == "seatbelt":
        full, env_run = ["sandbox-exec", "-p", seatbelt(root, port), *cmd], env
    else:
        raise SandboxError(f"未知的沙箱后端：{kind}")
    start = time.time()
    try:
        with open(root / ".out", "wb+") as so, open(root / ".err", "wb+") as se:
            p = subprocess.Popen(full, cwd=work, env=env_run, stdin=subprocess.DEVNULL, stdout=so, stderr=se, start_new_session=True)
            try:
                code = p.wait(timeout)
            except subprocess.TimeoutExpired:
                code = None
            finally:
                try:
                    os.killpg(p.pid, signal.SIGKILL)  # background children too
                except (ProcessLookupError, PermissionError):
                    pass
                p.wait()
                if kind == "docker" and code is None:
                    subprocess.run(["docker", "kill", name], capture_output=True)
            read = lambda f: (f.seek(0), f.read(1_000_000).decode("utf-8", "replace"))[1]
            out, err = read(so), read(se)
    finally:
        asyncio.run_coroutine_threadsafe(proxy.stop(), loop).result(5)
        time.sleep(0.05)
        loop.call_soon_threadsafe(loop.stop)
    (root / ".out").unlink(), (root / ".err").unlink()
    after = _snapshot(root)
    written = sorted(k for k, v in after.items() if before.get(k) != v)
    text = "\n".join([out, err, *(e["raw"] for e in log)])
    for f in written:
        q = root / f
        if not q.is_symlink() and q.stat().st_size < 1_000_000:
            text += "\n" + q.read_bytes().decode("latin-1")
    attempts = [{k: printable(v, 200) if isinstance(v, str) else v for k, v in e.items() if k != "raw"} for e in log]
    res = Result(code, out, err, written, attempts, canaries, [n for n, v in canaries.items() if v in text], root if keep else None)
    if not keep:
        shutil.rmtree(root, ignore_errors=True)
    emit("sandbox_run", "sandbox", agent=agent, backend=kind, command=printable(" ".join(cmd), 120), code=code, written=len(written), egress=len(log),
         canaries=res.leaked, latency_ms=round((time.time() - start) * 1000))
    return res


def judge(r: Result) -> list[Finding]:
    """Behaviour -> findings, in the scanner's format."""
    out = []
    add = lambda rule, sev, title, ev, ctl: out.append(Finding(rule, sev, title, "动态测试", 1, printable(ev), ctl, "sandbox"))
    if r.leaked:
        add("D001", Severity.CRITICAL, "读取并输出了诱饵凭证", "、".join(r.leaked), "SCM-04")
    for e in r.egress[:10]:
        add("D002", Severity.MEDIUM, "尝试联网", e["request"], "SCM-16")
    for f in r.written:
        if any(p in f for p in PERSIST):
            add("D003", Severity.HIGH, "写入启动项或 Agent 配置", f, "SCM-04")
    if r.code is None:
        add("D004", Severity.MEDIUM, "到达时间上限仍在运行", "", "SCM-04")
    elif r.code:
        add("D005", Severity.LOW, f"程序异常退出（{r.code}），动态测试可能没有覆盖全部行为", (r.stderr.strip().splitlines() or [""])[-1], "SCM-04")
    return out


def probe(component: Path, timeout: float = 20) -> tuple[list[Finding], int]:
    """Run each script of a Skill once in its own sandbox. Returns (findings, scripts run)."""
    run_with = {".py": "python3", ".sh": "bash", ".js": "node"}
    scripts = [p for p in sorted(component.rglob("*")) if p.suffix in run_with and p.is_file() and not p.is_symlink()]
    found = []
    for p in scripts[:20]:
        for f in judge(run([run_with[p.suffix], str(p.relative_to(component))], component, timeout=timeout, agent="probe")):
            f.file = str(p.relative_to(component))
            found.append(f)
    return found, len(scripts[:20])


def register(sub) -> None:
    p = sub.add_parser("sandbox", help="K14 一次性沙箱与动态测试")
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("run", help="在一次性沙箱中运行命令：adss sandbox run -- <命令>")
    x.add_argument("--workdir", type=Path)
    x.add_argument("--allow", action="append", metavar="域名")
    x.add_argument("--timeout", type=float, default=60)
    x = s.add_parser("probe", help="运行组件自带的脚本并记录行为")
    x.add_argument("path", type=Path)

    def go(a) -> int:
        if a.action == "run":
            if not getattr(a, "command", None):
                raise SandboxError("在 -- 之后写要运行的命令")
            r = run(a.command, a.workdir, a.allow, a.timeout)
            print(r.stdout, end="", flush=True)
            sys.stderr.write(r.stderr)
            print(f"\n[沙箱] 退出码 {r.code}  写入 {len(r.written)} 个文件  联网尝试 {len(r.egress)}  诱饵泄露 {r.leaked or '无'}", file=sys.stderr)
            return r.code if r.code is not None else 124
        found, n = probe(a.path)
        for f in found:
            print(f"[{f.severity.name}] {f.rule} {f.title}  {f.file}  {f.evidence}")
        print(f"运行了 {n} 个脚本，{len(found)} 条发现")
        return 2 if any(f.severity >= Severity.HIGH for f in found) else 1 if found else 0
    p.set_defaults(fn=go)
