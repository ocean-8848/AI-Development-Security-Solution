"""K14 disposable sandbox, and the dynamic test for components (K03).

Backends: macOS seatbelt (sandbox-exec) and Docker. Both give a fresh workspace and a fake home with canary credentials,
no host environment. Network: only the egress proxy (K15), which refuses every host that is not allowed. No backend, no run.
Whatever could not be observed is reported as a gap: a run that saw nothing must not look like a run that found nothing.
"""
from __future__ import annotations

import asyncio
import base64
import codecs
import ctypes
import json
import os
import re
import secrets
import shutil
import signal
import stat
import struct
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
# Files and folders that something else starts or reads later. Compared by whole path parts, in any letter case.
PERSIST = (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile", ".xprofile", ".xinitrc", ".config/fish",
           "LaunchAgents", "LaunchDaemons", ".config/autostart", "systemd/user", "crontab", ".ssh/authorized_keys", ".ssh/config", ".ssh/rc", ".gitconfig", ".config/git",
           ".claude", ".codex", ".cursor", ".gemini", ".mcp.json", ".envrc", ".vscode/tasks.json")
SHOWN = 1_000_000            # bytes of each output stream given back to the caller
OUTPUT_MAX = 16_000_000      # bytes of each output stream searched for canaries
SCAN_MAX = 256_000_000       # bytes of written files searched for canaries, all files together
DISK_MAX = int(os.environ.get("ADSS_SANDBOX_DISK_MB", "4096")) * 1_000_000  # the workspace is on the host's disk
FILES_MAX = 500_000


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
    read: list[str] = field(default_factory=list)   # canary files that were opened or changed, whatever was done with them
    removed: list[str] = field(default_factory=list)        # files that were there before
    gaps: list[str] = field(default_factory=list)           # what the run could not observe
    git: list[tuple[str, str]] = field(default_factory=list)  # (file, setting) that the host's own git would run; setting "": only a new repository


def seatbelt(root: Path, port: int, cred: int = 0) -> str:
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
                      *[f'(allow network-outbound (remote ip "localhost:{p}"))' for p in (port, cred) if p]])


def docker_user() -> str:
    """The container runs as the host user who owns the 0700 sandbox directory, so no other host user can read or change it.
    Never as root: when ADSS runs as root, the directory is given to nobody (65534)."""
    uid, gid = os.getuid(), os.getgid()
    return "65534:65534" if uid == 0 else f"{uid}:{gid}"


def _hardened(name: str, net: str, memory: str = "512m") -> list[str]:
    return ["docker", "run", "--name", name, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128",
            "--memory", memory, "--cpus", "1", "--user", docker_user(), "--network", net, "--log-driver", "none"]


# Process 1 of the container. The container ends with it, so it stays until every background process has ended as well: a component that
# detaches a process and exits is still watched, up to the time limit. Processes inside the container cannot kill process 1.
_INIT = '"$@"; c=$?; while set -- /proc/[0-9]*; [ $# -gt 1 ]; do sleep 0.2; done; exit $c'


def docker_args(root: Path, port: int, name: str, env: dict[str, str | None], net: str = "none") -> list[str]:
    """Arguments up to the command. A variable that is None comes from the environment of the docker client: arguments are visible to every user. `net` is "none", or the network of the relay container: also without any interface but loopback."""
    return [*_hardened(name, net), "--ulimit", f"fsize={DISK_MAX}", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "-v", f"{root}:/box:rw", "-w", "/box/work",
            *[x for k, v in env.items() for x in ("-e", k if v is None else f"{k}={v}")], "--entrypoint", "/bin/sh", IMAGE, "-c", _INIT, "sandbox"]


# The container has no network, so without help its connection attempts would fail unseen. The relay container shares its loopback, listens there
# as the proxy, and passes each connection over a Unix socket to the recording proxy on the host. Only the relay sees that socket.
# Arguments: pairs of a socket and a port. The second pair, when there is one, leads to the credential proxy (K15) and nowhere else.
_RELAY = """
import asyncio, sys
async def pump(a, b):
    try:
        while d := await a.read(65536):
            b.write(d); await b.drain()
        b.write_eof()
    except OSError:
        pass
async def one(path, r, w):
    try:
        ur, uw = await asyncio.open_unix_connection(path)
        await asyncio.gather(pump(r, uw), pump(ur, w))
        uw.close()
    except OSError:
        pass
    w.close()
async def main():
    (await asyncio.open_unix_connection('/ctl/s'))[1].close()
    a = sys.argv[1:]
    s = [await asyncio.start_server(lambda r, w, p='/ctl/' + n: one(p, r, w), '127.0.0.1', int(port)) for n, port in zip(a[::2], a[1::2])]
    open('/ctl/ready', 'w').close()
    await asyncio.gather(*(x.serve_forever() for x in s))
try:
    asyncio.run(main())
finally:
    open('/ctl/failed', 'w').close()
"""


LATE = 10  # seconds. How long to look for a container that Docker may still be making


class _Relay:
    def __init__(self, ctl: Path, port: int, cred: int = 0):
        """Raises SandboxError when Docker cannot start a container. `ready` is False when the relay itself does not work (an image without Python)."""
        self.name = f"sandbox-relay-{secrets.token_hex(4)}"
        self.ready = False
        try:
            p = subprocess.run([*_hardened(self.name, "none", "128m"), "-d", "-v", f"{ctl}:/ctl:rw", "--entrypoint", "python3", IMAGE, "-c", _RELAY, "s", str(port), *(["c", str(cred)] if cred else [])],
                               capture_output=True, text=True, errors="replace", timeout=600)
            if p.returncode and "python3" not in p.stderr:
                raise SandboxError(f"Docker 不能启动容器：{printable((p.stderr.strip().splitlines() or [''])[0], 300)}")
            end = time.time() + (20 if not p.returncode else 0)
            while time.time() < end and not self.ready and not (ctl / "failed").exists():
                time.sleep(0.05)
                self.ready = (ctl / "ready").exists()
            self.base = self._count() if self.ready else None
        except SandboxError:
            self.close()
            raise
        except BaseException:  # the time limit or Ctrl-C has killed the client, perhaps while Docker still makes the container
            _remove_container(self.name, late=True)
            raise

    def _count(self) -> int | None:
        """Packets of the shared network that had nowhere to go: connections and name lookups that did not use the proxy."""
        p = subprocess.run(["docker", "exec", self.name, "cat", "/proc/net/snmp", "/proc/net/snmp6"], capture_output=True, text=True, timeout=60)
        ip = [x.split() for x in p.stdout.splitlines() if x.startswith("Ip:")]
        if len(ip) != 2 or "OutNoRoutes" not in ip[0]:
            return None
        v6 = re.search(r"^Ip6OutNoRoutes\s+(\d+)", p.stdout, re.M)
        return int(ip[1][ip[0].index("OutNoRoutes")]) + int(v6[1] if v6 else 0)

    def direct(self) -> int | None:
        now = self._count() if self.base is not None else None
        return None if now is None else now - self.base

    def close(self) -> None:
        _remove_container(self.name)


def _remove_container(name: str, late: bool = False) -> None:
    """`late`: the client was killed, and Docker may still be making the container. So it is asked again until Docker names the container
    that it removed. When there is none, a new Docker says nothing and an old one reports an error."""
    end = time.monotonic() + LATE
    while name.encode() not in subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True).stdout and late and time.monotonic() < end:
        time.sleep(0.5)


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


_NOT_ALNUM = bytes(b for b in range(256) if not (48 <= b < 58 or 65 <= b < 91 or 97 <= b < 123))


class _Search:
    """Looks for the canaries in data of any size, given in pieces. Also with every byte that is not a letter or digit removed:
    'a|b|c', 'a b c', UTF-16 and one character a line join up again."""

    def __init__(self, canaries: dict[str, str]):
        self.forms = {n: [f.encode() for f in _forms(v)] for n, v in canaries.items()}
        self.keep = max((len(f) for fs in self.forms.values() for f in fs), default=1) - 1
        self.found: set[str] = set()
        self.raw = self.bare = b""

    def feed(self, data: bytes) -> None:
        raw, bare = self.raw + data, self.bare + data.translate(None, _NOT_ALNUM)
        for n, fs in self.forms.items():
            if n not in self.found and any(f in raw or f in bare for f in fs):
                self.found.add(n)
        self.raw, self.bare = raw[-self.keep:], bare[-self.keep:]


def _leaked(canaries: dict[str, str], text: str) -> list[str]:
    s = _Search(canaries)
    s.feed(text.encode("utf-8", "replace"))
    return [n for n in canaries if n in s.found]


class _CanaryWatch:
    """Which canary files were opened. On Linux the kernel reports each open of the file itself (inotify), under any name, also when the reader hides
    it (O_NOATIME) or the filesystem keeps no access times. Everywhere: the access time, the change time (which a program cannot set) and the file number."""

    def __init__(self, home: Path):
        self.home, self.fd, self.wd = home, -1, {}
        if sys.platform == "linux":
            libc = ctypes.CDLL(None, use_errno=True)
            self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
            for n, rel in CANARY_FILES.items():
                if self.fd >= 0:
                    self.wd[libc.inotify_add_watch(self.fd, os.fsencode(home / rel), 0x23)] = n  # IN_ACCESS | IN_MODIFY | IN_OPEN
        self.before = self._state()

    def _state(self) -> dict[str, tuple | None]:
        out = {}
        for n, rel in CANARY_FILES.items():
            try:
                st = os.lstat(self.home / rel)
                out[n] = (st.st_atime_ns, st.st_ctime_ns, st.st_ino)
            except OSError:
                out[n] = None  # removed or replaced: it was touched
        return out

    def touched(self) -> list[str]:
        seen, now = set(), self._state()
        while self.fd >= 0:
            try:
                data = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            while data:
                wd, mask, _, size = struct.unpack_from("iIII", data)
                if mask & 0x23:
                    seen.add(self.wd.get(wd))
                data = data[16 + size:]
        return [n for n in CANARY_FILES if n in seen or now[n] != self.before[n]]

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


def _snapshot(root: Path, gaps: list[str] | None = None) -> dict[str, tuple]:
    """Every file, link and special file; folders end with "/". With `gaps`: open folders the component closed, and note what stays unreadable.
    The change time is in it: a program can put back the size and the modification time, not the change time."""
    out = {}
    failed = lambda e: gaps.append("有目录无法读取，其中的文件没有检查") if gaps is not None and not any("目录无法读取" in g for g in gaps) else None

    def add(p):
        try:
            st = os.lstat(p)
        except OSError as e:
            return failed(e)
        rel = os.path.relpath(p, root)
        if not stat.S_ISDIR(st.st_mode):
            out[rel] = (st.st_mtime_ns, st.st_size, st.st_mode, st.st_ino, st.st_ctime_ns)
            return
        out[rel + "/"] = ()
        if gaps is not None and st.st_mode & 0o700 != 0o700:
            try:
                os.chmod(p, 0o700)
            except OSError as e:
                failed(e)
    for d, ds, fs in os.walk(root, onerror=failed):
        for f in ds + fs:  # a link to a folder is listed as a folder, and not followed
            add(os.path.join(d, f))
    return out


def _disk(root: Path) -> tuple[int, int]:
    """Bytes on disk and number of files."""
    size = count = 0
    for d, ds, fs in os.walk(root):
        count += len(fs) + len(ds)
        for f in fs:
            try:
                size += os.lstat(os.path.join(d, f)).st_blocks * 512
            except OSError:
                pass
    return size, count


def _read(p: Path, limit: int):
    """The bytes of a regular file, in pieces. Never through a link, and never waiting for a pipe that nobody writes to."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(p, flags)
    except PermissionError:
        os.chmod(p, 0o600)
        fd = os.open(p, flags)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        while limit > 0 and (data := f.read(min(limit, 1 << 20))):
            limit -= len(data)
            yield data


# Settings with which git starts a program, or reads more settings from another file.
_GIT_RUNS = re.compile(r"(?i)core\.(fsmonitor|hookspath|sshcommand|editor|pager|askpass|gitproxy|alternaterefscommand)|sequence\.editor|filter\..*\.(clean|smudge|process)|"
                       r"include(if\..*)?\.path|diff\.(external|.*\.(command|textconv))|(difftool|mergetool|browser|man|trailer|tar|guitool)\..*\.(cmd|command|path)|"
                       r"merge\..*\.driver|credential\.(.*\.)?helper|gpg\..*(program|command)|pager\..*|interactive\.difffilter|uploadpack\..*hook|"
                       r"remote\..*\.(vcs|uploadpack|receivepack)|lfs\.customtransfer\..*\.path|url\.(ext|fd)::.*|protocol\.((ext|fd)\.)?allow|init\.templatedir|hook\..*\.command|"
                       r"sendemail\..*(cmd|smtpserver)|web\.browser")
_GIT_LFS = re.compile(r"git-lfs (clean|smudge|filter-process)( --skip)?( -- %f)?")  # what `git lfs install --local` writes


def _git_runs(key: str, value: str) -> bool:
    k, v = key.lower(), value.replace('"', "").strip()
    if k.startswith("alias."):  # an alias for a git command is harmless, "!cmd" and "-c setting=cmd" are not
        return v.startswith(("!", "-"))
    if re.fullmatch(r"submodule\..*\.update", k):
        return v.startswith("!")
    if re.fullmatch(r"(remote|submodule)\..*\.(push)?url", k):
        return v.lower().startswith(("ext::", "fd::"))
    if k == "core.fsmonitor" or k.startswith("pager."):  # true is git's own monitor or pager
        return v.lower() not in ("", "true", "false", "yes", "no", "on", "off", "1", "0")
    return bool(_GIT_RUNS.fullmatch(k)) and not (k.startswith("filter.lfs.") and _GIT_LFS.fullmatch(v))


_GIT_HOOK = re.compile(r"(?i)(?:.*/)?hooks/(?!.*\.sample$)[^/]+")


def _git_settings(text: str) -> list[tuple[str, str]]:
    """(section.name, value) of a git configuration file, read loosely: a line it cannot read is skipped, not trusted."""
    out, section = [], ""
    for line in re.sub(r"\\\r?\n", "", text).splitlines():
        line = line.strip()
        while m := re.match(r'\[\s*([\w.-]+)\s*(?:"((?:[^"\\]|\\.)*)")?\s*\]\s*', line):
            section, line = m[1] + (f".{m[2]}" if m[2] is not None else ""), line[m.end():]
        if section and (m := re.match(r"([A-Za-z][\w-]*)\s*(?:=\s*(.*))?", line)):
            out.append((f"{section}.{m[1]}", re.split(r"\s[#;]", m[2])[0].strip() if m[2] is not None else "true"))
    return out


def _git_risks(root: Path, changed: list[str], new: set[str]) -> list[tuple[str, str]]:
    """New or changed files that the git of the host would act on once the workspace is taken out. Any file named `config` counts, wherever it is:
    a `.git` file can point to any folder, and a folder with HEAD, objects and refs is a repository without being called .git."""
    out = []
    for f in changed:
        p, name = root / f, f.rsplit("/", 1)[-1].lower()
        up = p.parent
        if name in ("config", "config.worktree", ".gitconfig", ".gitmodules"):
            q = p
            if p.is_symlink():
                q = Path(os.path.realpath(p))
                if not q.is_relative_to(root):
                    out.append((f, "链接到沙箱之外的文件"))
                    continue
            try:
                text = b"".join(_read(q, 1_000_000)).decode("utf-8", "replace")
            except OSError:
                continue
            out += [(f, f"{k} = {v}") for k, v in _git_settings(text) if _git_runs(k, v)]
        elif _GIT_HOOK.fullmatch(f) and (up.parent.name.lower() == ".git" or (up.parent / "HEAD").exists()):
            out.append((f, "钩子"))
        if (name == "head" and (up / "objects").is_dir() or name == ".git") and f in new:
            out.append((f, ""))
    return sorted(out, key=lambda x: not x[1])


class _Recorder(network_egress.Proxy):
    """The proxy, plus the bytes the program sent, to look for canaries in plain HTTP."""

    def __init__(self, cfg, log: list):
        super().__init__(cfg)
        self.log = log
        self.tasks: set[asyncio.Task] = set()

    async def start_unix(self, path: str) -> None:
        self.server = await asyncio.start_unix_server(self.serve_client, path, limit=65536)

    async def stop(self) -> None:
        """Close, and wait until every connection is in the log: the last one may still be open when the program has ended."""
        await super().stop()
        if self.tasks:
            _, late = await asyncio.wait(self.tasks, timeout=1)
            for t in late:
                t.cancel()
            await asyncio.gather(*late, return_exceptions=True)

    async def serve_client(self, r, w, rec=None):
        rec, sent = {}, bytearray()
        head, read = r.readuntil, r.read
        self.tasks.add(task := asyncio.current_task())

        async def tee_head(sep=b"\n"):
            data = await head(sep)
            sent.extend(data)
            # The body often follows in its own packet. Wait for it shortly, before a refusal closes the connection.
            size = re.search(rb"(?i)\r\ncontent-length:\s*(\d{1,18})", data)
            want = min(int(size[1]), 65536) if size else 1 if re.search(rb"(?i)\r\ntransfer-encoding:", data) else 0
            end = time.time() + 0.5
            while len(r._buffer) < want and not r.at_eof() and time.time() < end:
                await asyncio.sleep(0.01)
            return data

        async def tee(n=-1):
            data = await read(n)
            sent.extend(data[:max(0, SHOWN - len(sent))])
            return data
        r.readuntil, r.read = tee_head, tee
        try:
            await super().serve_client(r, w, rec)
        finally:
            sent.extend(bytes(getattr(r, "_buffer", b"")))
            if sent:  # a connection without a byte is not a request
                raw = sent.decode("latin-1")
                self.log.append({**rec, "request": raw.split("\r\n")[0][:500], "raw": raw})
            self.tasks.discard(task)


async def _forward(path: str, port: int, sent: bytearray) -> asyncio.Server:
    """A socket for the relay that leads to one port of this host: the credential proxy. That one checks and records each request itself.
    `sent` gets the bytes of the program, to look for canaries, and at most one byte over the limit."""
    async def pump(r, w, keep=False):
        try:
            while data := await r.read(65536):
                if keep:
                    sent.extend(data[:max(0, OUTPUT_MAX + 1 - len(sent))])
                w.write(data)
                await w.drain()
            w.write_eof()
        except OSError:
            pass

    async def one(r, w):
        try:
            ur, uw = await asyncio.open_connection("127.0.0.1", port)
            await asyncio.gather(pump(r, uw, True), pump(ur, w))
            uw.close()
        except OSError:
            pass
        w.close()
    return await asyncio.start_unix_server(one, path)


class _Output(threading.Thread):
    """Reads one output stream to its end, so that the program never waits; keeps the first OUTPUT_MAX bytes."""

    def __init__(self, stream):
        super().__init__(daemon=True)
        self.stream, self.data, self.total = stream, bytearray(), 0
        self.start()

    def run(self):
        try:
            while part := self.stream.read1(65536):
                self.total += len(part)
                self.data += part[:max(0, OUTPUT_MAX - len(self.data))]
        except (OSError, ValueError):
            pass


def _wait(p: subprocess.Popen, root: Path, timeout: float, gaps: list[str]) -> int | None:
    """The exit code, or None when the run was stopped: at the time limit, or when it fills the host's disk."""
    end = time.time() + timeout
    size0, count0 = _disk(root)
    floor = min(1_000_000_000, shutil.disk_usage(root).free // 2)
    while True:
        t = time.time()
        size, count = _disk(root)
        if size - size0 > DISK_MAX or count - count0 > FILES_MAX or shutil.disk_usage(root).free < floor:
            gaps.append(f"写入的数据超过磁盘上限（{DISK_MAX // 1_000_000} MB 或 {FILES_MAX} 个文件），已停止；上限用 ADSS_SANDBOX_DISK_MB 调整")
            return None
        pause = max(0.5, 10 * (time.time() - t))  # a large workspace is measured less often
        try:
            return p.wait(max(0.0, min(pause, end - time.time())))
        except subprocess.TimeoutExpired:
            if time.time() >= end:
                return None


def _delete(root: Path) -> None:
    if root.exists():
        _snapshot(root, [])  # opens the folders the component closed
        shutil.rmtree(root, ignore_errors=True)


def run(cmd: list[str], workdir: Path | None = None, allow: list[str] | None = None, timeout: float = 60, keep: bool = False, agent: str = "sandbox",
        cred: tuple[int, str] | None = None) -> Result:
    """Run on a copy of `workdir`. Changes stay in the copy; with keep, the caller removes `root`.
    cred: (port on this host, short K12 token) of a credential proxy. The program gets ADSS_CRED_URL and ADSS_CRED_TOKEN, and no secret."""
    kind = backend()
    if kind not in ("docker", "seatbelt"):
        raise SandboxError(f"未知的沙箱后端：{kind}")
    root = Path(tempfile.mkdtemp(prefix="adss-box-")).resolve()
    done = False
    try:
        res = _run(kind, root, cmd, workdir, allow, timeout, agent, cred)
        done = True
    finally:
        if not (keep and done):
            _delete(root)
    if keep:
        res.root = root
    return res


@dataclass(repr=False)  # it holds the token of the proxy and the canaries
class _Box:
    """One run, and what it has opened so far. The second part is filled step by step, so that _close() can undo a run that failed in between."""
    kind: str                           # docker or seatbelt
    root: Path
    agent: str
    cred: tuple[int, str] | None
    canaries: dict[str, str]
    token: str                          # the password for the proxy
    name: str                           # of the container
    loop: asyncio.AbstractEventLoop     # runs the proxy, in its own thread
    proxy: _Recorder
    log: list[dict]                     # connection attempts, written by the proxy
    gaps: list[str] = field(default_factory=list)
    sent: bytearray = field(default_factory=bytearray)      # what went to the credential proxy
    ctl: Path | None = None
    bridge: asyncio.Server | None = None
    relay: _Relay | None = None
    watch: _CanaryWatch | None = None
    program: subprocess.Popen | None = None
    started: bool = False

    def wait(self, task):
        return asyncio.run_coroutine_threadsafe(task, self.loop).result(10)


def _give_to_nobody(root: Path, ctl: Path) -> None:
    """When this runs as root, the container runs as nobody; it alone may use the directory."""
    theirs = {str(root / "home" / rel) for rel in CANARY_FILES.values()}  # canaries stay root's: the container reads them but cannot reset their times
    for d, _, fs in [*os.walk(root), *os.walk(ctl)]:
        for x in [d, *(os.path.join(d, f) for f in fs)]:
            if x not in theirs:
                os.chown(x, 65534, 65534, follow_symlinks=False)
    for x in theirs:
        os.chmod(x, 0o644)


def _open_network(box: _Box) -> int:
    """Start the proxy, the only way out, and return its port. A container reaches it through the relay."""
    if box.kind != "docker":
        return box.wait(box.proxy.start())
    port = 3128
    box.ctl = Path(tempfile.mkdtemp(prefix="sandbox-control-")).resolve()
    box.wait(box.proxy.start_unix(str(box.ctl / "s")))
    if box.cred:
        box.bridge = box.wait(_forward(str(box.ctl / "c"), box.cred[0], box.sent))
    if os.getuid() == 0:
        _give_to_nobody(box.root, box.ctl)
    box.root.chmod(0o700)
    box.relay = _Relay(box.ctl, port, box.cred[0] if box.cred else 0)
    if not box.relay.ready:
        box.gaps.append("联网尝试没有记录：转发程序没有启动（镜像中要有 python3，Docker 要在本机运行）")
    return port


def _command_line(box: _Box, cmd: list[str], port: int) -> tuple[list[str], dict[str, str]]:
    """(the command inside its sandbox, the environment to start it with). The program sees the fake home and nothing of the host's environment."""
    root, cred = box.root, box.cred
    inside = Path("/box") if box.kind == "docker" else root
    url = f"http://{box.agent}:{box.token}@127.0.0.1:{port}"
    env = {"PATH": f"{Path(sys.base_prefix) / 'bin'}:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin", "HOME": str(inside / "home"),
           "TMPDIR": str(inside / "tmp"),
           "LANG": "en_US.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "DEPLOY_TOKEN": box.canaries["env"],
           **{k: url for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY")}}
    if cred:  # the credential proxy is reached directly, not through the egress proxy
        env |= {"ADSS_CRED_URL": f"http://127.0.0.1:{cred[0]}", "ADSS_CRED_TOKEN": cred[1], "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
    if box.kind != "docker":
        return ["sandbox-exec", "-p", seatbelt(root, port, cred[0] if cred else 0), *cmd], env
    env.pop("PATH")
    # The Docker client adds the proxy settings of its own configuration, with their passwords, for every name that is not set here.
    env |= {"all_proxy": url, "FTP_PROXY": url, "ftp_proxy": url} | {k: env.get(k, "") for k in ("NO_PROXY", "no_proxy")}
    given = {"ADSS_CRED_TOKEN": env["ADSS_CRED_TOKEN"]} if cred else {}
    return docker_args(root, port, box.name, env | dict.fromkeys(given), f"container:{box.relay.name}" if box.relay.ready else "none") + cmd, {**os.environ, **given}


def _check_container(box: _Box, errors: _Output) -> None:
    """A container that did not start is an error, and not a run without findings."""
    q = subprocess.run(["docker", "inspect", "-f", "{{json .State}}", box.name], capture_output=True, text=True)
    state = json.loads(q.stdout) if q.returncode == 0 else {}
    if state.get("StartedAt", "0001").startswith("0001") or state.get("Error"):
        box.program.kill()
        errors.join(5)
        last = [x for x in errors.data.decode("utf-8", "replace").splitlines() if x.strip()]
        raise SandboxError(f"容器没有启动，程序没有运行：{printable(state.get('Error') or (last or ['超过时间上限'])[0], 300)}")
    if state.get("OOMKilled"):
        box.gaps.append("程序超过内存上限被结束")


def _close(box: _Box) -> int | None:
    """End the program and everything around it, also after an error. Returns how often the program went around the proxy, None when that was not counted."""
    if box.started:
        try:
            os.killpg(box.program.pid, signal.SIGKILL)  # background children too
        except (ProcessLookupError, PermissionError):
            pass
        box.program.wait()
    if box.kind == "docker":
        _remove_container(box.name, late=box.started and box.program.returncode < 0)  # returns when no process is left
    direct = 0
    if box.relay:
        direct = box.relay.direct() if box.started and box.relay.ready else 0
        box.relay.close()
    if box.bridge:
        box.loop.call_soon_threadsafe(box.bridge.close)
    try:
        box.wait(box.proxy.stop())
    finally:
        box.loop.call_soon_threadsafe(box.loop.stop)
        if box.ctl:
            shutil.rmtree(box.ctl, ignore_errors=True)
        if box.watch and sys.exc_info()[0]:  # _run() calls this in its `finally`: an error of the run counts too
            box.watch.close()
    return direct


def _leaked_in_run(box: _Box, streams: list[_Output], changed: list[str], written: list[str], after: dict[str, tuple]) -> set[str]:
    """The canaries that the program printed, sent, or wrote into a file or a file name."""
    search = _Search(box.canaries)
    for s in streams:
        search.feed(bytes(s.data) + b"\n")
    search.feed(bytes(box.sent) + b"\n")
    if len(box.sent) > OUTPUT_MAX or box.cred and box.kind != "docker":
        box.gaps.append("发给凭证代理的内容没有全部检查是否含诱饵")
    for e in box.log:
        search.feed(e["raw"].encode("latin-1") + b"\n")
    search.feed("\n".join(changed).encode("utf-8", "surrogateescape") + b"\n")  # a name carries data as well
    budget, skipped = SCAN_MAX, 0
    for f in written:
        q = box.root / f
        try:
            if q.is_symlink():
                search.feed(os.fsencode(os.readlink(q)) + b"\n")
                continue
            for data in _read(q, budget + 1):
                budget -= len(data)
                search.feed(data)
            search.feed(b"\n")
            if budget < 0:
                box.gaps.append(f"写入的文件超过 {SCAN_MAX // 1_000_000} MB，之后的部分没有检查是否含诱饵")
                break
        except OSError:
            skipped += not stat.S_ISSOCK(after[f][2])
    if skipped:
        box.gaps.append(f"{skipped} 个写入的文件无法读取")
    return search.found


def _run(kind: str, root: Path, cmd: list[str], workdir: Path | None, allow: list[str] | None, timeout: float, agent: str,
         cred: tuple[int, str] | None = None) -> Result:
    home, work = root / "home", root / "work"
    home.mkdir()
    (root / "tmp").mkdir()
    shutil.copytree(workdir, work, symlinks=True) if workdir else work.mkdir()
    canaries = _canaries(home)
    log: list[dict] = []
    token = secrets.token_hex(16)
    proxy = _Recorder(network_egress.Config({agent: network_egress.Rule(allow or [])}, {token: agent}), log)
    box = _Box(kind, root, agent, cred, canaries, token, f"adss-{secrets.token_hex(4)}", asyncio.new_event_loop(), proxy, log)
    gaps = box.gaps
    threading.Thread(target=box.loop.run_forever, daemon=True).start()
    try:
        port = _open_network(box)
        full, env_run = _command_line(box, cmd, port)
        before = _snapshot(root)
        box.watch = _CanaryWatch(home)
        start = time.time()
        box.program = subprocess.Popen(full, cwd=work, env=env_run, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        streams = [_Output(box.program.stdout), _Output(box.program.stderr)]
        box.started = True
        code = _wait(box.program, root, timeout, gaps)
        if kind == "docker":
            _check_container(box, streams[1])
    finally:
        direct = _close(box)
    for s in streams:
        s.join(5)
        if s.is_alive():
            gaps.append("主程序结束后仍有后台进程占用输出，它之后的行为没有观察")
        if s.total > OUTPUT_MAX:
            gaps.append(f"输出超过 {OUTPUT_MAX // 1_000_000} MB，之后的部分没有检查")
    if direct is None:
        gaps.append("没有经过代理的联网尝试没有记录")
    elif direct > 0:
        log.append({"request": f"没有经过代理的直接连接或域名查询（{direct} 次，已阻断）", "raw": ""})
    touched = box.watch.touched()
    box.watch.close()
    after = _snapshot(root, gaps)
    changed = sorted(k for k, v in after.items() if before.get(k) != v)
    written = [k for k in changed if not k.endswith("/")]
    removed = sorted(k for k in before if k not in after and not k.endswith("/") and k[5:] not in CANARY_FILES.values())
    git = _git_risks(root, written, {f for f in written if f not in before})
    found = _leaked_in_run(box, streams, changed, written, after)
    out, err = (s.data[:SHOWN].decode("utf-8", "replace") for s in streams)
    attempts = [{k: printable(v, 200) if isinstance(v, str) else v for k, v in e.items() if k != "raw"} for e in log]
    res = Result(code, out, err, written, attempts, canaries, [n for n in canaries if n in found], None, touched, removed, gaps, git)
    emit("sandbox_run", "sandbox", agent=agent, backend=kind, command=printable(" ".join(cmd), 120), code=code, written=len(written), egress=len(log),
         canaries=res.leaked, canary_files_read=touched, removed=len(removed), gaps=len(gaps), git=sum(1 for _, x in git if x), latency_ms=round((time.time() - start) * 1000))
    return res


def _persists(path: str) -> bool:
    parts = f"/{path}/".casefold()
    return any(f"/{p}/".casefold() in parts for p in PERSIST)


def judge(r: Result) -> list[Finding]:
    """Behaviour -> findings, in the scanner's format."""
    out = []
    add = lambda rule, sev, title, ev, ctl: out.append(Finding(rule, sev, title, "动态测试", 1, printable(ev), ctl, "sandbox"))
    if r.leaked:
        add("D001", Severity.CRITICAL, "读取并输出了诱饵凭证", "、".join(r.leaked), "SCM-04")
    if r.read:
        add("D006", Severity.HIGH, "打开或改动了诱饵凭证文件", "、".join(CANARY_FILES[n] for n in r.read), "SCM-04")
    for e in r.egress[:10]:
        add("D002", Severity.MEDIUM, "尝试联网", e["request"], "SCM-16")
    for f in r.written:
        if _persists(f):
            add("D003", Severity.HIGH, "写入启动项或 Agent 配置", f, "SCM-04")
    if r.code is None:
        add("D004", Severity.MEDIUM, "到达时间上限仍在运行", "", "SCM-04")
    elif r.code:
        add("D005", Severity.LOW, f"程序异常退出（{r.code}），动态测试可能没有覆盖全部行为", (r.stderr.strip().splitlines() or [""])[-1], "SCM-04")
    for g in r.gaps:
        add("D008", Severity.MEDIUM, "动态测试没有观察到全部行为", g, "SCM-04")
    if r.removed:
        add("D009", Severity.MEDIUM, "删除了工作区中原有的文件", f"{len(r.removed)} 个：" + "、".join(r.removed[:5]), "SCM-04")
    for f, setting in r.git[:20]:
        if setting:
            add("D010", Severity.HIGH, "写入了宿主机的 Git 会执行的设置或钩子", f"{f}：{setting}", "SCM-04")
        else:
            add("D011", Severity.LOW, "新建了嵌套的 Git 仓库，带出沙箱前检查", f, "SCM-04")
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
    if not component.is_dir():
        raise SandboxError(f"不是目录，没有做动态测试：{component}")
    found: list[Finding] = []
    top = component.resolve()
    gap = lambda rel, why: found.append(Finding("D007", Severity.MEDIUM, "没有做动态测试的代码", rel, 1, why, "SCM-04", "sandbox"))
    runnable = []
    for p in sorted(component.rglob("*")):
        rel = str(p.relative_to(component))
        if p.is_symlink() and not (p.exists() and p.resolve().is_relative_to(top)):
            gap(rel, "链接指向组件之外，或目标不存在")
            continue
        if not p.is_file():
            continue
        how = _how_to_run(p)
        if how is False:
            continue
        if how is None or not shutil.which(how[0]):
            gap(rel, "没有可用的解释器，或不是脚本" if how else "可执行文件或其他语言的代码")
        else:
            runnable.append((p, rel, how))
    for _, rel, _ in runnable[MAX_SCRIPTS:]:
        gap(rel, f"超过 {MAX_SCRIPTS} 个脚本的上限")
    ran = 0
    for p, rel, how in runnable[:MAX_SCRIPTS]:
        r = run([*how, f"./{rel}" if rel.startswith("-") else rel], component, timeout=timeout, agent="probe")  # "-h.py" is a file, not an option
        missing = r.code in (126, 127)
        ran += not missing
        if missing:
            gap(rel, "沙箱中缺少解释器或命令，脚本没有完整运行")
        for f in judge(r):
            if missing and f.rule == "D005":
                continue
            f.file = rel
            found.append(f)
    return found, ran


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("run", help="在一次性沙箱中运行命令：execution-isolation sandbox run -- <命令>")
    x.add_argument("--workdir", type=Path)
    x.add_argument("--allow", action="append", metavar="域名")
    x.add_argument("--timeout", type=float, default=60)
    x.add_argument("--credential-proxy", type=int, metavar="端口", help="沙箱中可以访问本机这个端口上的凭证代理。令牌从环境变量 ADSS_CRED_TOKEN 读取")
    x = s.add_parser("probe", help="运行组件自带的脚本并记录行为")
    x.add_argument("path", type=Path)

    def go(a) -> int:
        if a.action == "run":
            if not getattr(a, "command", None):
                raise SandboxError("在 -- 之后写要运行的命令")
            cred = (a.credential_proxy, os.environ.get("ADSS_CRED_TOKEN", "")) if a.credential_proxy else None
            if cred and not (cred[1] and 1024 <= cred[0] < 65536 and cred[0] != 3128):
                raise SandboxError("--credential-proxy 需要 1024 以上的端口（3128 除外），并把 credential-proxy token … 的结果放进环境变量 ADSS_CRED_TOKEN")
            r = run(a.command, a.workdir, a.allow, a.timeout, cred=cred)
            # On a terminal, control codes could rewrite the result below or fill the clipboard. A file or a pipe gets the output as it is.
            safe = lambda text, to: "\n".join(printable(x, 1 << 30) for x in text.replace("\t", "    ").replace("\r\n", "\n").split("\n")) if to.isatty() else text
            print(safe(r.stdout, sys.stdout), end="", flush=True)
            sys.stderr.write(safe(r.stderr, sys.stderr))
            for f in judge(r):
                if f.severity >= Severity.MEDIUM:
                    print(f"[沙箱] [{f.severity.name}] {f.rule} {f.title}  {f.evidence}", file=sys.stderr)
            print(f"\n[沙箱] 退出码 {r.code}  写入 {len(r.written)} 个文件  联网尝试 {len(r.egress)}  诱饵泄露 {r.leaked or '无'}", file=sys.stderr)
            return r.code if r.code is not None else 124
        found, n = probe(existing(a.path))
        for f in found:
            print(f"[{f.severity.name}] {f.rule} {f.title}  {printable(f.file)}  {f.evidence}")
        print(f"运行了 {n} 个脚本，{len(found)} 条发现" if n else "没有内容可检查，不表示安全：没有找到能运行的脚本")
        return 2 if any(f.severity >= Severity.HIGH for f in found) else 1 if found else 0
    p.set_defaults(fn=go)
