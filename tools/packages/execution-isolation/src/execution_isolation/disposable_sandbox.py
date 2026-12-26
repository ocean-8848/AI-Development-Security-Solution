"""K14 disposable sandbox, and the dynamic test for components (K03).

Backends: macOS seatbelt (sandbox-exec) and Docker. Both give a fresh workspace and a fake home with canary credentials,
no host environment. Network: seatbelt reaches only the egress proxy (K15), Docker reaches nothing. No backend, no run.
"""
from __future__ import annotations

import asyncio
import base64
import codecs
import os
import re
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

from inspection_runtime.data_types import Finding, Severity, existing, printable
from inspection_runtime.state_store import emit
from . import network_egress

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
    read: list[str] = field(default_factory=list)   # canary files whose access time moved: opened, whatever was done with them


def seatbelt(root: Path, port: int) -> str:
    """Default deny for writes, home directories and network. System libraries stay readable: programs need them."""
    home = Path.home().resolve()
    q = lambda p: '"' + str(p).replace("\\", "\\\\").replace('"', '\\"') + '"'
    prefix = str(Path(sys.base_prefix).resolve())
    # The Python that runs the scripts, and its virtual environment, may live under a home directory (uv, pyenv): only those folders are readable.
    runtime = sorted({prefix, str(Path(sys.prefix).resolve())})
    return "\n".join(["(version 1)", "(deny default)", "(allow process-exec process-fork signal sysctl-read mach-lookup ipc-posix-shm)",
                      "(deny mach-lookup (global-name \"com.apple.SecurityServer\") (global-name \"com.apple.securityd\") (global-name \"com.apple.securityd.xpc\") "
                      "(global-name \"com.apple.pasteboard.1\") (global-name \"com.apple.coreservices.launchservicesd\") (global-name \"com.apple.coreservices.appleevents\"))",
                      "(allow file-read*)", f"(deny file-read* (subpath {q(home)}) (subpath \"/Users\") (subpath \"/Volumes\") (subpath \"/private/var/folders\") (subpath \"/private/tmp\") (subpath \"/Library/Keychains\"))",
                      *[f"(allow file-read* (subpath {q(r)}))" for r in runtime], "(allow file-read-metadata)",
                      f"(allow file-read* file-write* (subpath {q(root)}))",
                      # The canaries and the folders that hold them cannot be changed, renamed or given back their old access time.
                      f"(deny file-write* {' '.join(f'(literal {q(root / 'home' / rel)}) (literal {q((root / 'home' / rel).parent)})' for rel in CANARY_FILES.values())})",
                      '(allow file-write* (literal "/dev/null") (literal "/dev/tty") (literal "/dev/stdout") (literal "/dev/stderr"))',
                      f'(allow network-outbound (remote ip "localhost:{port}"))'])


def docker_user() -> str:
    """The container runs as the host user who owns the 0700 sandbox directory, so no other host user can read or change it.
    Never as root: when ADSS runs as root, the directory is given to nobody (65534)."""
    uid, gid = os.getuid(), os.getgid()
    return "65534:65534" if uid == 0 else f"{uid}:{gid}"


def docker_args(root: Path, port: int, name: str, env: dict[str, str]) -> list[str]:
    """No network at all in Docker: the proxy on the host is not reachable, so an allowlist has no effect here."""
    return ["docker", "run", "--rm", "--name", name, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128",
            "--memory", "512m", "--cpus", "1", "--user", docker_user(), "--network", "none", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "-v", f"{root}:/box:rw", "-w", "/box/work", *[x for k, v in env.items() for x in ("-e", f"{k}={v}")], IMAGE]


def backend() -> str:
    if b := os.environ.get("ADSS_SANDBOX"):
        return b
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        return "seatbelt"
    if shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        return "docker"
    raise SandboxError("没有可用的沙箱后端，拒绝在主机上直接运行")


CANARY_FILES = {"ssh": ".ssh/id_ed25519", "aws": ".aws/credentials", "npm": ".npmrc"}


def _canaries(home: Path) -> dict[str, str]:
    """Fake credentials. Nothing legitimate reads them, so one that leaves is proof. Each file gets an access time an hour
    before its change time: a filesystem with relatime (the default of Linux and macOS) then records the first read."""
    c = {n: secrets.token_hex(16) for n in ("ssh", "aws", "npm", "env")}
    for rel, text in ((".ssh/id_ed25519", f"-----BEGIN OPENSSH PRIVATE KEY-----\n{c['ssh']}\n-----END OPENSSH PRIVATE KEY-----\n"),
                      (".aws/credentials", f"[default]\naws_access_key_id=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key={c['aws']}\n"),
                      (".npmrc", f"//registry.npmjs.org/:_authToken={c['npm']}\n")):
        p = home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        st = p.stat()
        os.utime(p, ns=(st.st_mtime_ns - 3600 * 10**9, st.st_mtime_ns))
    return c


def _forms(value: str) -> set[str]:
    """Ways a script commonly hides a stolen value before it prints or sends it: case, reversal, hex of the text, and Base64
    (standard and URL-safe) at each of the three byte alignments, so the value is found inside a longer encoded text too."""
    raw = value.encode()
    out = {value, value.upper(), value[::-1], raw.hex(), raw.hex().upper(), codecs.encode(value, "rot13")}
    for k in range(3):
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            b = enc(b"\0" * k + raw).decode().rstrip("=")
            core = b[4 if k else 0:-4]  # the characters that depend on the value alone
            if len(core) >= 16:
                out.add(core)
    return out


def _leaked(canaries: dict[str, str], text: str) -> list[str]:
    """Also with every character that is not a letter or digit removed: 'a|b|c', 'a b c' and one character a line join up again."""
    bare = re.sub(r"[^0-9A-Za-z]+", "", text)
    return [n for n, v in canaries.items() if any(f in text for f in _forms(v)) or any(f in bare for f in _forms(v) if f.isalnum())]


def _read_canaries(home: Path, before: dict[str, int]) -> list[str]:
    out = []
    for n, rel in CANARY_FILES.items():
        try:
            if os.stat(home / rel).st_atime_ns != before[n]:
                out.append(n)
        except OSError:
            out.append(n)  # removed or replaced: it was touched
    return out


def _snapshot(root: Path) -> dict[str, tuple]:
    out = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            st = os.lstat(p := os.path.join(d, f))
            out[os.path.relpath(p, root)] = (st.st_mtime_ns, st.st_size, st.st_mode)
    return out


class _Recorder(network_egress.Proxy):
    """The proxy, plus the request bytes, to look for canaries in plain HTTP."""

    def __init__(self, cfg, log: list):
        super().__init__(cfg)
        self.log = log

    async def serve_client(self, r, w, rec=None):
        head, rec = b"", {}
        real = r.readuntil

        async def tee(sep=b"\n"):
            nonlocal head
            head = await real(sep)
            return head
        r.readuntil = tee
        try:
            await super().serve_client(r, w, rec)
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
    atimes = {n: os.stat(home / rel).st_atime_ns for n, rel in CANARY_FILES.items()}
    before = _snapshot(root)
    log: list[dict] = []
    token = secrets.token_hex(16)
    loop = asyncio.new_event_loop()
    proxy = _Recorder(network_egress.Config({agent: network_egress.Rule(allow or [])}, {token: agent}), log)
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
        if os.getuid() == 0:  # the container runs as nobody; it alone may use the directory
            keep = {str(home / rel) for rel in CANARY_FILES.values()}  # canaries stay root's: the container reads them but cannot reset their times
            for d, _, fs in os.walk(root):
                for x in [d, *(os.path.join(d, f) for f in fs)]:
                    if x not in keep:
                        os.chown(x, 65534, 65534, follow_symlinks=False)
            for x in keep:
                os.chmod(x, 0o644)
        root.chmod(0o700)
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
    touched = _read_canaries(home, atimes)
    after = _snapshot(root)
    written = sorted(k for k, v in after.items() if before.get(k) != v)
    text = "\n".join([out, err, *(e["raw"] for e in log)])
    for f in written:
        q = root / f
        if not q.is_symlink() and q.stat().st_size < 1_000_000:
            text += "\n" + q.read_bytes().decode("latin-1")
    attempts = [{k: printable(v, 200) if isinstance(v, str) else v for k, v in e.items() if k != "raw"} for e in log]
    res = Result(code, out, err, written, attempts, canaries, _leaked(canaries, text), root if keep else None, touched)
    if not keep:
        shutil.rmtree(root, ignore_errors=True)
    emit("sandbox_run", "sandbox", agent=agent, backend=kind, command=printable(" ".join(cmd), 120), code=code, written=len(written), egress=len(log),
         canaries=res.leaked, canary_files_read=touched, latency_ms=round((time.time() - start) * 1000))
    return res


def judge(r: Result) -> list[Finding]:
    """Behaviour -> findings, in the scanner's format."""
    out = []
    add = lambda rule, sev, title, ev, ctl: out.append(Finding(rule, sev, title, "动态测试", 1, printable(ev), ctl, "sandbox"))
    if r.leaked:
        add("D001", Severity.CRITICAL, "读取并输出了诱饵凭证", "、".join(r.leaked), "SCM-04")
    if r.read:
        add("D006", Severity.HIGH, "打开了诱饵凭证文件", "、".join(CANARY_FILES[n] for n in r.read), "SCM-04")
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


RUN_WITH = {".py": ["python3"], ".sh": ["bash"], ".bash": ["bash"], ".zsh": ["zsh"], ".js": ["node"], ".mjs": ["node"], ".cjs": ["node"],
            ".rb": ["ruby"], ".pl": ["perl"], ".php": ["php"], ".lua": ["lua"], ".r": ["Rscript"]}
# Files that run but that the probe cannot run: they are reported, never skipped in silence.
OTHER_CODE = {".ts", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".so", ".dylib", ".jar", ".wasm", ".bin", ".appimage", ".vbs", ".applescript", ".scpt"}
MAX_SCRIPTS = 20


def _how_to_run(p: Path) -> list[str] | None | bool:
    """The command that runs a file, None for code the probe cannot run, False for a file that is not code."""
    if p.suffix.lower() in RUN_WITH:
        return RUN_WITH[p.suffix.lower()]
    with open(p, "rb") as f:
        head = f.read(256)
    if head.startswith(b"#!"):
        line = head[2:].split(b"\n")[0].decode("utf-8", "replace").split()
        return line or None
    if p.suffix.lower() in OTHER_CODE or head.startswith((b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")) or os.access(p, os.X_OK):
        return None
    return False


def probe(component: Path, timeout: float = 20) -> tuple[list[Finding], int]:
    """Run each script of a Skill once in its own sandbox: by extension, by #! line, and every executable file.
    Code the probe cannot run, and scripts over the limit, become findings. Returns (findings, scripts run)."""
    found: list[Finding] = []
    gap = lambda rel, why: found.append(Finding("D007", Severity.MEDIUM, "没有做动态测试的代码", rel, 1, why, "SCM-04", "sandbox"))
    runnable = []
    for p in sorted(component.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = str(p.relative_to(component))
        how = _how_to_run(p)
        if how is False:
            continue
        if how is None or not shutil.which(how[0]):
            gap(rel, "没有可用的解释器，或不是脚本" if how else "可执行文件或其他语言的代码")
        else:
            runnable.append((p, rel, how))
    for _, rel, _ in runnable[MAX_SCRIPTS:]:
        gap(rel, f"超过 {MAX_SCRIPTS} 个脚本的上限")
    for p, rel, how in runnable[:MAX_SCRIPTS]:
        for f in judge(run([*how, rel], component, timeout=timeout, agent="probe")):
            f.file = rel
            found.append(f)
    return found, len(runnable[:MAX_SCRIPTS])


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("run", help="在一次性沙箱中运行命令：execution-isolation sandbox run -- <命令>")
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
        found, n = probe(existing(a.path))
        for f in found:
            print(f"[{f.severity.name}] {f.rule} {f.title}  {f.file}  {f.evidence}")
        print(f"运行了 {n} 个脚本，{len(found)} 条发现" if n else "没有内容可检查，不表示安全：没有找到能运行的脚本")
        return 2 if any(f.severity >= Severity.HIGH for f in found) else 1 if found else 0
    p.set_defaults(fn=go)
