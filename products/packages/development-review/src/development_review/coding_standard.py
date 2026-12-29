"""K13 secure coding standard: one file, compiled into what each coding agent reads, and the same rules checked on the code that comes out.

Text in the context of a model is advice. So every rule that a program can decide also has a check, used by the hook and by the merge request audit.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from inspection_runtime.data_types import Severity, printable
from inspection_runtime.finding_output import HIGH, LOW, MED, Found, conclude, files, read
from inspection_runtime.state_store import db, emit, now_iso, rows
from security_policies import client_settings, coding_rules
from security_policies.coding_rules import by_language, core, feedback, label, load, notice

BEGIN, END = "<!-- adss:code-standard begin -->", "<!-- adss:code-standard end -->"


# ---------- what the agents read ----------

def block(d: dict) -> str:
    return f"{BEGIN}\n<!-- 由 development-review coding-standard 生成，不要手工修改 -->\n{core(d)}{END}\n"


def repo_files(d: dict) -> dict[str, str]:
    """Files that a repository carries. AGENTS.md holds a marked block, so a project keeps its own text around it."""
    out = {}
    for lang, globs in d["languages"].items():
        body, pats = by_language(d, lang), [f"**/{g}" for g in globs]
        out[f".claude/rules/adss-{lang}.md"] = f"---\npaths: {json.dumps(pats)}\n---\n\n{body}"
        out[f".cursor/rules/adss-{lang}.mdc"] = f"---\ndescription: 公司安全编码规范（{lang}）\nglobs: {','.join(pats)}\nalwaysApply: false\n---\n\n{body}"
    return out


def compile_all(d: dict) -> dict[str, str]:
    """The first one is the file itself: the hook and the review of merge requests check with it, so it goes out together with the text for the agents."""
    return {coding_rules.FILE: Path(d["source"]["path"]).read_text("utf-8"), "claude/CLAUDE.md": core(d), "codex/AGENTS.md": block(d), "team-rules/cursor-and-copilot.md": core(d),
            **{f"repo/{k}": v for k, v in {"AGENTS.md": block(d), **repo_files(d)}.items()}}


def _merge(old: str, new: str) -> str:
    """Put the block into a file that may hold other text. A broken pair of markers is not guessed at."""
    n = old.count(BEGIN), old.count(END)
    if n == (0, 0):
        return new if not old.strip() else f"{old.rstrip()}\n\n{new}"
    if n != (1, 1) or old.index(BEGIN) > old.index(END):
        raise ValueError("规范的开始和结束标记不成对，请先手工修复")
    return old[:old.index(BEGIN)] + new.rstrip("\n") + old[old.index(END) + len(END):]


def _safe(root: Path, name: str) -> Path:
    """A repository is untrusted: a link must not make this tool write somewhere else."""
    p = root / name
    if any(x.is_symlink() for x in [p, *p.parents] if x != root and root in x.parents) or not p.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"{name} 是符号链接，不写入")
    return p


def sync(d: dict, root: Path) -> list[str]:
    if not root.is_dir():
        raise ValueError(f"不是目录：{root}")
    want = {"AGENTS.md": None, **repo_files(d)}
    plan = {}
    for name, text in want.items():
        p = _safe(root, name)
        old = p.read_text("utf-8") if p.exists() else ""
        new = _merge(old, block(d)) if text is None else text
        if new != old:
            plan[p] = new
    for p, text in plan.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, "utf-8")
    return [p.relative_to(root).as_posix() for p in plan]


# ---------- is it still there ----------

IN_REPOSITORY = "下一步：运行 development-review coding-standard sync <仓库>，看过改动再提交"
ON_COMPUTER = "下一步：由管理员运行 development-review coding-standard compile --out <目录>，再重新下发，例如用 products/deploy/workstation/coding-standard/install-standard.sh"


def _state(f: Found, name: str, have: str | None, want: str, todo: str, sev: Severity = HIGH) -> None:
    if have is None:
        f.add("H030", sev, "没有公司安全编码规范", name, todo, "DEV-02")
    elif want.strip() not in have:
        f.add("H031", sev, "规范被改动，或者不是当前版本", name, todo, "DEV-02")


def check_repo(d: dict, root: Path) -> Found:
    f = Found()
    text = lambda n: read(_safe(root, n)) if _safe(root, n).is_file() else None
    _state(f, "AGENTS.md", text("AGENTS.md"), block(d), IN_REPOSITORY)
    for name, want in repo_files(d).items():
        _state(f, name, text(name), want, IN_REPOSITORY, MED)
    return f


CARRIED = re.compile(re.escape(BEGIN) + r"\n.*\n# 公司安全编码规范（(.+?)，")
IN_USE = "CREATE TABLE IF NOT EXISTS standard_in_repositories(project TEXT PRIMARY KEY, version TEXT, state TEXT, wanted TEXT, commit_sha TEXT, at TEXT)"
STATES = ("current", "changed", "outdated", "missing")


def carried(d: dict, text: str | None) -> tuple[str, str]:
    """(version, state) of the standard in the AGENTS.md of a repository. `changed`: it names this version and has another text."""
    if not text or not (m := CARRIED.search(text)):
        return "", "missing"
    return printable(m[1], 40), "current" if block(d).strip() in text else "changed" if m[1] == str(d["version"]) else "outdated"


def record(d: dict, project: str, commit: str, text: str | None) -> None:
    """Every audit of a merge request also notes which standard the target branch carries."""
    version, state = carried(d, text)
    with db(IN_USE) as c:
        c.execute("INSERT INTO standard_in_repositories VALUES(?,?,?,?,?,?) ON CONFLICT(project) DO UPDATE SET version=excluded.version, state=excluded.state, wanted=excluded.wanted, commit_sha=excluded.commit_sha, at=excluded.at",
                  (project, version, state, str(d["version"]), commit, now_iso()))


def in_repositories() -> list[dict]:
    with db(IN_USE) as c:
        return rows(c.execute("SELECT project, version, state, wanted, commit_sha AS commit_id, at FROM standard_in_repositories ORDER BY project"))


def _repositories_report(known: list[dict]) -> tuple[Found, list[str]]:
    f, says = Found(), {"missing": ("H030", "没有公司安全编码规范"), "changed": ("H031", "规范被改动"), "outdated": ("H031", "规范不是当前版本")}
    for r in known:
        if r["state"] in says:
            f.add(says[r["state"]][0], MED, says[r["state"]][1], r["project"], f"仓库中 {r['version'] or '没有'}，应为 {r['wanted']}。{IN_REPOSITORY}", "DEV-02")
    return f, [f"{r['project']}\t{r['version'] or '-'}\t{r['state']}\t{r['at'][:10]}" for r in known] + ["只包括做过合并请求审计的仓库，状态是最近一次审计时目标分支的内容"]


def places(d: dict, home: Path | None = None, managed: Path | None = None) -> list[dict]:
    """Where the standard should be on this computer and whether it is: what a device reports about itself. No content of the files."""
    f, _ = check_host(d, home, managed)
    bad = {x.file: {"H030": "missing", "H031": "changed", "H032": "overridden"}[x.rule] for x in f}
    home, managed = home or Path.home(), managed or coding_rules.managed_folder()
    over = str(home / ".codex/AGENTS.override.md")
    return [{"client": "claude", "state": bad.get(str(managed / "CLAUDE.md"), "current")}, {"client": "hook", "state": bad.get(str(managed / coding_rules.FILE), "current")},
            {"client": "codex", "state": bad.get(over) or bad.get(str(home / ".codex/AGENTS.md"), "current")}]


def about_standard(d: dict) -> dict:
    return {k: d["source"][k] for k in ("version", "sha256", "origin", "owner")}


def check_host(d: dict, home: Path | None = None, managed: Path | None = None) -> tuple[Found, list[str]]:
    """The files that the agents on this machine load. It cannot see what a running session has in its context."""
    f, home = Found(), home or Path.home()
    managed = managed or coding_rules.managed_folder()
    have = [p.read_text("utf-8", "replace") for p in [managed / "CLAUDE.md"] if p.is_file()]
    try:
        have.append(client_settings.parse(client_settings.claude_managed(managed)).get("claudeMd") or "")
    except (OSError, ValueError, AttributeError):
        pass
    _state(f, str(managed / "CLAUDE.md"), "\n".join(have) if any(have) else None, core(d), ON_COMPUTER)
    file = managed / coding_rules.FILE
    _state(f, str(file), file.read_text("utf-8", "replace") if file.is_file() else None, Path(d["source"]["path"]).read_text("utf-8"), ON_COMPUTER)
    over, agents = home / ".codex/AGENTS.override.md", home / ".codex/AGENTS.md"
    if over.is_file():
        f.add("H032", HIGH, "AGENTS.override.md 使 Codex 不读取公司规范", str(over), "", "DEV-02")
    _state(f, str(agents), agents.read_text("utf-8", "replace") if agents.is_file() else None, block(d), ON_COMPUTER)
    return f, ["Codex 的用户级文件可以被员工修改，所以要定期检查；Cursor 和 Copilot 的团队规则在各自的管理后台，这里看不到"]


# ---------- the same rules on code ----------

def _which(d: dict) -> list[str]:
    return [x for x in (label(d), notice(d)) if x]


def scan_tree(d: dict, root: Path) -> tuple[Found, list[str]]:
    f, base, n = Found(), root if root.is_dir() else root.parent, 0
    for p in files(root, *(g for gs in d["languages"].values() for g in gs), limit=20_000):
        n += 1
        rel = p.relative_to(base).as_posix()
        text = read(p)
        f += feedback(d, {rel: list(enumerate(text.splitlines(), 1))}, LOW, lambda _, text=text: text)
    manual = [r["id"] for r in d["rules"] if not r.get("checks") and not r.get("needs") and r["id"] != "CS06"]
    return f, [*_which(d), f"检查了 {n} 个文件", f"这里不能检查的规则：{'、'.join(manual)}。它们由变更闸门、模型审计和人判断"]


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("compile", help="生成各工具读取的文件，由 MDM 或管理后台下发")
    x.add_argument("--out", type=Path, required=True)
    s.add_parser("sync", help="把规范写入一个仓库").add_argument("path", type=Path)
    x = s.add_parser("check", help="检查仓库或本机的规范是否存在并且是当前版本")
    x.add_argument("path", type=Path, nargs="?"), x.add_argument("--host", action="store_true", help="检查本机，不检查仓库")
    y = s.add_parser("repositories", help="列出每个仓库用的是哪个版本的规范；数据来自合并请求审计")
    for q in (x, y):
        q.add_argument("--format", choices=["text", "json"], default="text")
    s.add_parser("scan", help="用规范检查代码").add_argument("path", type=Path)
    for x in (q for n, q in s.choices.items() if n != "repositories"):
        x.add_argument("--standard", type=Path, help="公司的规范文件；默认依次用 ADSS_STANDARD、托管目录中的文件和自带的示例")

    def go(a) -> int:
        if a.action == "repositories":
            known = in_repositories()
            f, notes = _repositories_report(known)
            return conclude(f, "codestd", "仓库中的规范", a.format, notes, repositories=known)
        d = load(a.standard)
        if a.action == "compile":
            for n, t in compile_all(d).items():
                (a.out / n).parent.mkdir(parents=True, exist_ok=True)
                (a.out / n).write_text(t, "utf-8")
                print(a.out / n)
            return 0
        if a.action == "sync":
            done = sync(d, a.path)
            emit("code_standard_synced", "codestd", version=str(d["version"]), files=len(done))
            print("\n".join(f"已更新 {x}" for x in done) or "已经是当前版本")
            return 0
        if a.action == "scan":
            f, notes = scan_tree(d, a.path)
            return conclude(f, "codestd", str(a.path), notes=notes)
        if a.host == bool(a.path):
            raise ValueError("写一个仓库目录，或者使用 --host")
        f, notes = check_host(d) if a.host else (check_repo(d, a.path), [])
        if a.host and d["source"]["origin"] == "managed":
            notes.append(f"没有用 --standard 写批准的规范文件，所以 {coding_rules.FILE} 只和它自己比较，不能证明它没有被改过")
        about = about_standard(d) | ({"places": places(d)} if a.host else {})
        return conclude(f, "codestd", "本机" if a.host else str(a.path), a.format, [*_which(d), *notes], standard=about)
    p.set_defaults(fn=go)
