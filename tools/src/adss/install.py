"""K04 safe install: quarantine -> scan -> install the scanned copy -> record it in the lock file."""
from __future__ import annotations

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
from .models import Report, Verdict, home, printable
from .scan import _llm, canonical, package_of, redact_config, scan_mcp_servers, scan_path, sha, tree_digest

SKILL_DIRS = {"claude": ".claude/skills", "codex": ".agents/skills"}


class InstallError(RuntimeError):
    pass


def lock_load() -> dict:
    p = home() / "lock.json"
    return json.loads(p.read_text("utf-8")) if p.exists() else {}


def lock_put(key: str, value: dict) -> None:
    data = lock_load()
    data[key] = {**value, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    tmp = home() / "lock.json.tmp"
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), "utf-8")
    tmp.replace(home() / "lock.json")


def at_terminal() -> bool:
    """An agent's shell has no terminal."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def human_types(phrase: str, prompt: str) -> str | None:
    """What a person typed, "" for Enter or Ctrl-C. None without a terminal."""
    if not at_terminal():
        return None
    try:
        return input(f"{prompt}\n输入 {phrase} 确认，直接回车表示不同意：").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def human_confirms(phrase: str, prompt: str) -> bool:
    """Only a person at a terminal may override a verdict."""
    return human_types(phrase, prompt) == phrase


def gate_verdict(report: Report, accept_risk: bool, name: str) -> str:
    if report.verdict == Verdict.PASS:
        return "scan"
    if accept_risk and human_confirms(name, f"⚠️  裁决为 {report.verdict.name}。你将接受这个风险。"):
        return "human"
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


def install_skill(source: str, client: str, scope: str, llm: str, accept_risk: bool, show, cwd: Path | None = None) -> Path:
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
    _llm(r, files, llm)
    return r, info


def install_mcp(name: str, server: dict, client: str, scope: str, llm: str, accept_risk: bool, show) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
        raise InstallError("Server 名称只允许字母、数字、- 和 _")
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
