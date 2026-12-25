"""K04 safe install: quarantine -> scan -> install the scanned copy -> record it in the lock file."""
from __future__ import annotations

import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import packages
from .llm import option
from .models import Report, Verdict, home, printable
from .people import human_confirms, record_approval
from .scan import package_of, redact_config, review_component, scan_mcp_servers, scan_path, show, tree_digest
from .store import canonical, emit, sha

SKILL_DIRS = {"claude": ".claude/skills", "codex": ".agents/skills"}


class InstallError(RuntimeError):
    pass


def lock_load() -> dict:
    p = home() / "lock.json"
    return json.loads(p.read_text("utf-8")) if p.exists() else {}


def lock_put(key: str, value: dict) -> None:
    """Read, change and replace lock.json under an exclusive lock, so two installs at once both stay recorded.
    The file is written to a private temporary file (0600) and renamed into place."""
    import fcntl
    with open(os.open(home() / "lock.json.lock", os.O_RDWR | os.O_CREAT, 0o600)) as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        data = lock_load()
        data[key] = {**value, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        fd, tmp = tempfile.mkstemp(dir=home(), prefix="lock.json.", suffix=".tmp")  # mode 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            os.replace(tmp, home() / "lock.json")
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


def gate_verdict(report: Report, accept_risk: bool, name: str) -> str:
    """Return who lets it in: "scan", or the login name of the person who accepted the risk."""
    if report.verdict == Verdict.PASS:
        return "scan"
    if accept_risk and human_confirms(name, f"⚠️  裁决为 {report.verdict.name}。你将接受这个风险。"):
        person = getpass.getuser()
        record_approval("install", name, person, "install", verdict=report.verdict.name, digest=report.digest)
        return person
    raise InstallError(f"裁决为 {report.verdict.name}，未安装。人工复核后，由本人在终端中加 --accept-risk 重新运行。")


def _checkout(source: str, work: Path) -> tuple[Path, str]:
    """source: a local directory, or https://host/repo[.git][#ref][:subdir]."""
    if not re.match(r"[a-z+]+://|git@", source):
        src = Path(source).expanduser()
        if not src.is_dir():
            raise InstallError(f"目录不存在：{source}")
        dst = work / "src"
        shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        return dst, "local"
    m = re.fullmatch(r"(https://[^#\s]+?)(?:#([\w./-]+?))?(?::([\w./ -]+))?", source)
    if not m:
        raise InstallError("只支持 https Git 地址：https://host/repo[#ref][:subdir]")
    url, ref, sub = m.groups()
    if ref and ref.startswith("-"):
        raise InstallError("ref 无效")
    repo = work / "repo"
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    git = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always"]
    run = lambda *a: subprocess.run([*git, *a], check=True, capture_output=True, text=True, env=env, timeout=120).stdout.strip()
    try:
        run("init", "-q", str(repo))
        run("-C", str(repo), "fetch", "-q", "--depth", "1", "--", url, ref or "HEAD")
        run("-C", str(repo), "checkout", "-q", "FETCH_HEAD")
        commit = run("-C", str(repo), "rev-parse", "HEAD")
    except (subprocess.SubprocessError, OSError) as e:
        raise InstallError(f"无法获取仓库：{url}") from e
    shutil.rmtree(repo / ".git")
    target = (repo / (sub or ".")).resolve()
    if not target.is_relative_to(repo.resolve()) or not target.is_dir():
        raise InstallError("子目录无效")
    return target, commit


def install_skill(source: str, client: str, scope: str, llm: str, accept_risk: bool, cwd: Path | None = None) -> Path:
    with tempfile.TemporaryDirectory(prefix="adss-") as tmp:
        src, commit = _checkout(source, Path(tmp))
        if not (src / "SKILL.md").is_file():
            raise InstallError("来源中没有 SKILL.md。用 #ref:子目录 指定 Skill 所在目录。")
        head = (src / "SKILL.md").read_text("utf-8", "replace")
        m = re.search(r"\A---\n(?:(?!---)[\s\S])*?^name:\s*[\"']?([A-Za-z0-9_-]{1,64})[\"']?\s*$", head, re.M)
        if not m:
            raise InstallError("SKILL.md 缺少有效的 name（只允许字母、数字、- 和 _）")
        name = m[1]
        report = scan_path(src, "skill", llm)
        base = Path.home() if scope == "user" else (cwd or Path.cwd())
        dest = base / SKILL_DIRS[client] / name
        old = lock_load().get(f"skill:{dest}")
        files = {str(p.relative_to(src)): sha(p.read_bytes()) for p in sorted(src.rglob("*")) if p.is_file() and not p.is_symlink()}
        if old:
            before = old.get("files", {})
            diff = [f"+ {f}" for f in files if f not in before] + [f"- {f}" for f in before if f not in files] + \
                   [f"~ {f}" for f in files if f in before and before[f] != files[f]]
            print("与已登记版本的差异：" + (", ".join(printable(d) for d in diff) or "无"))
        show(report)
        by = gate_verdict(report, accept_risk, name)
        if dest.exists() and not old:
            raise InstallError(f"目标已存在且不是由 adss 安装：{dest}")
        # Install the scanned copy, and prove that it is the scanned copy.
        dest.parent.mkdir(parents=True, exist_ok=True)
        stage = dest.with_name(f".{name}.adss-new")
        shutil.rmtree(stage, ignore_errors=True)
        shutil.copytree(src, stage, symlinks=True)
        if tree_digest(stage) != report.digest:
            shutil.rmtree(stage)
            raise InstallError("内容在扫描后发生变化")
        if dest.exists():
            shutil.rmtree(dest)
        stage.rename(dest)
        lock_put(f"skill:{dest}", {"digest": report.digest, "source": source, "commit": commit, "files": files,
                                   "verdict": report.verdict.name, "approved_by": by, "llm": report.llm})
        return dest


def scan_mcp(name: str, server: dict, llm: str) -> tuple[Report, dict]:
    """Scan the launch configuration and, for npm / PyPI servers, the published code."""
    r = Report(name, "mcp-server", sha(canonical(server)), scan_mcp_servers({name: server}, "config"))
    info: dict = {}
    files = {"config": canonical(redact_config({name: server}))}
    if pkg := package_of(server):
        eco, pname, ver = pkg
        with tempfile.TemporaryDirectory(prefix="adss-") as tmp:
            try:
                got, digest, rep = packages.fetch(eco, pname, ver, Path(tmp))
                r.findings += rep
                info = {"package": f"{eco}:{pname}@{got}", "sha256": digest}
                if digest:
                    sub = scan_path(Path(tmp), "package", llm)
                    r.findings += sub.findings
                    r.gaps += sub.gaps
                    r.llm, r.llm_summary = sub.llm, sub.llm_summary
                    return r, info
            except packages.PackageError as e:
                r.gaps.append(f"无法审查包代码：{e}")
    elif server.get("url"):
        info = {"url": server["url"]}
    else:
        r.gaps.append("不是 npm / PyPI 包，未审查启动程序的代码")
    review_component(r, files, llm)
    return r, info


def install_mcp(name: str, server: dict, client: str, scope: str, llm: str, accept_risk: bool) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):  # a leading - would be read as an option of the client
        raise InstallError("Server 名称只允许字母、数字、- 和 _，并以字母或数字开头")
    if "url" in server:
        u = server["url"]
        if not isinstance(u, str) or not re.fullmatch(r"https://[^\s]+", u):
            raise InstallError("远程 MCP Server 的地址必须是 https:// 开头，且不含空白")
    elif not isinstance(server.get("command"), str) or not server["command"] or server["command"].startswith("-"):
        raise InstallError("启动命令无效")
    report, info = scan_mcp(name, server, llm)
    show(report)
    by = gate_verdict(report, accept_risk, name)
    if client == "claude":
        cmd = ["claude", "mcp", "add", "--scope", scope]
        cmd += ["--transport", "http", name, server["url"]] if "url" in server else [name, "--", server["command"], *server["args"]]
    else:
        cmd = ["codex", "mcp", "add", name]
        cmd += ["--url", server["url"]] if "url" in server else ["--", server["command"], *server["args"]]
    if subprocess.run(cmd).returncode:
        raise InstallError(f"{client} mcp add 失败")
    lock_put(f"mcp:{client}:{name}", {"digest": report.digest, "server": redact_config({name: server})[name], **info,
                                      "verdict": report.verdict.name, "approved_by": by, "llm": report.llm})


def installed_skills(cwd: Path) -> list[Path]:
    roots = [Path.home() / d for d in SKILL_DIRS.values()]
    for base in [cwd, *cwd.parents]:
        roots += [base / d for d in SKILL_DIRS.values()]
        if (base / ".git").exists():
            break
    return sorted({p.parent.resolve() for r in roots if r.is_dir() for p in r.glob("*/SKILL.md")})


def status(cwd: Path) -> list[dict]:
    """Compare installed skills with the lock file. Finds installs that no hook could see."""
    lock = {Path(k[6:]).resolve(): v for k, v in lock_load().items() if k.startswith("skill:")}
    out = []
    for p in installed_skills(cwd):
        entry = lock.get(p)
        state = "unregistered" if not entry else "ok" if entry["digest"] == tree_digest(p) else "changed"
        out.append({"path": p, "state": state})
    return out


def register(sub) -> None:
    p = sub.add_parser("install", help="K04 先扫描，再安装扫描过的副本")
    w = p.add_subparsers(dest="what", required=True)
    for what in ("skill", "mcp"):
        x = w.add_parser(what)
        x.add_argument("source" if what == "skill" else "name")
        x.add_argument("--client", choices=["claude", "codex"], default="claude")
        x.add_argument("--scope", choices=["user", "project"], default="user")
        x.add_argument("--accept-risk", action="store_true", help="人工接受风险，只能在终端中使用")
        option(x)
        if what == "mcp":
            x.add_argument("--url")
            x.set_defaults(command=[])  # cli.main puts everything after -- here

    def go(a) -> int:
        try:
            if a.what == "skill":
                print(f"已安装：{install_skill(a.source, a.client, a.scope, a.llm, a.accept_risk)}")
                return 0
            if bool(a.url) == bool(a.command):
                raise InstallError("在 --url 和 -- <启动命令> 中选择一个")
            server = {"url": a.url} if a.url else {"command": a.command[0], "args": a.command[1:]}
            install_mcp(a.name, server, a.client, a.scope, a.llm, a.accept_risk)
            print(f"已安装：{a.name}")
            return 0
        except InstallError as e:
            print(f"⛔ {e}", file=sys.stderr)
            return 2
    p.set_defaults(fn=go)

    def compare(a) -> int:
        found = status(Path.cwd())
        for s in found:
            print({"ok": "✅ 已登记", "changed": "⛔ 已变更", "unregistered": "🟡 未登记"}[s["state"]], printable(str(s["path"])))
        names = {state: [s["path"].name for s in found if s["state"] == state] for state in ("changed", "unregistered")}
        emit("component_status", "install", **names)
        return 2 if names["changed"] else 0
    sub.add_parser("status", help="K04 比对已安装的 Skill 与登记记录").set_defaults(fn=compare)
