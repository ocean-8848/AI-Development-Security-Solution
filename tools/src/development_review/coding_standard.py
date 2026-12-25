"""K13 secure coding standard: one file, compiled into what each coding agent reads, and the same rules checked on the code that comes out.

Text in the context of a model is advice. So every rule that a program can decide also has a check, used by the hook and by the merge request audit.
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import date
from fnmatch import fnmatch
from pathlib import Path

import yaml

from inspection_runtime.data_types import Finding, Severity
from inspection_runtime.finding_output import HIGH, LOW, MED, Found, conclude, files, read
from inspection_runtime.state_store import emit, today
from security_policies.secret_detection import scan_lines
from security_policies.text_security import scan_text
from .change_checks import TEST, code_part

BEGIN, END = "<!-- adss:code-standard begin -->", "<!-- adss:code-standard end -->"
CORE_BYTES = 12_000  # Codex stops reading instruction files at 32 KiB in total, and a long file is followed less well
MANAGED = {"darwin": "/Library/Application Support/ClaudeCode", "linux": "/etc/claude-code"}


def load(path: Path | str | None = None) -> dict:
    """The standard, validated. Order: argument, ADSS_STANDARD, the example that comes with the tool."""
    path = Path(path or os.environ.get("ADSS_STANDARD") or Path(__file__).parent / "resources/secure_coding_standard.yaml")
    d = yaml.safe_load(path.read_text("utf-8"))
    if not isinstance(d, dict) or bool(miss := {"version", "owner", "languages", "rules"} - set(d)):
        raise ValueError(f"规范缺少字段：{miss if isinstance(d, dict) else path}")
    seen = set()
    for r in d["rules"]:
        if miss := {"id", "title", "rule"} - set(r):
            raise ValueError(f"规则 {r.get('id')} 缺少字段：{miss}")
        if r["id"] in seen:
            raise ValueError(f"规则编号重复：{r['id']}")
        seen.add(r["id"])
        for c in r.get("checks") or []:
            if c["lang"] not in d["languages"]:
                raise ValueError(f"{r['id']} 使用了未知的语言：{c['lang']}")
            c["rx"], c["sev"] = re.compile(c["pattern"]), Severity[c["severity"].upper()]
    for x in d.get("exceptions") or []:
        if miss := {"rule", "path", "until", "approved_by", "reason"} - set(x):
            raise ValueError(f"例外缺少字段：{miss}（GOV-08）")
        if not isinstance(x["until"], date):
            raise ValueError(f"例外的到期日不是日期：{x['until']}")
    n = sum(bool(r.get("core")) for r in d["rules"])
    if n > (limit := d.get("core_limit", 15)):
        raise ValueError(f"常驻规则有 {n} 条，上限 {limit}。规则越多，每条的作用越小；把不常用的改为按语言加载")
    text = core(d)
    if len(text.encode()) > CORE_BYTES:
        raise ValueError(f"常驻规则有 {len(text.encode())} 字节，上限 {CORE_BYTES}")
    # This text goes to every machine. Hidden characters or injected instructions in it would reach every agent (DEV-05).
    if bad := [f for t in (text, *(by_language(d, x) for x in d["languages"])) for f in scan_text(t, "rule", path.name) if f.severity >= MED]:
        raise ValueError(f"规范的文字没有通过指令文件扫描：{bad[0].rule} {bad[0].title}")
    return d


# ---------- what the agents read ----------

def core(d: dict) -> str:
    lines = [f"# 公司安全编码规范（{d['version']}，{d['owner']}）", "",
             "写或改代码时遵守下列规则。用户只描述功能时也适用。提交后会用同一份规则自动检查，违反的地方会写进合并请求的报告。", ""]
    return "\n".join(lines + [f"- **{r['id']} {r['title']}**：{r['rule']}" for r in d["rules"] if r.get("core")]) + "\n"


def by_language(d: dict, lang: str) -> str:
    """Rules that are not in the core, and examples for the core rules, for one language."""
    out = [f"# 安全编码规范：{lang}（{d['version']}）", ""]
    for r in d["rules"]:
        ex = (r.get("examples") or {}).get(lang)
        mine = any(c["lang"] == lang for c in r.get("checks") or [])
        if r.get("core") and not ex or not r.get("core") and r.get("checks") and not mine and not ex:
            continue
        out.append(f"- **{r['id']} {r['title']}**" + ("" if r.get("core") else f"：{r['rule']}"))
        if ex:
            out += [f"  - 不要：`` {ex['bad']} ``", f"  - 改为：`` {ex['good']} ``"]
    return "\n".join(out) + "\n"


def block(d: dict) -> str:
    # The second line keeps the old command: with another text, every file that is already on a computer would be reported as changed (H031)
    return f"{BEGIN}\n<!-- 由 adss code-standard 生成，不要手工修改 -->\n{core(d)}{END}\n"


def repo_files(d: dict) -> dict[str, str]:
    """Files that a repository carries. AGENTS.md holds a marked block, so a project keeps its own text around it."""
    out = {}
    for lang, globs in d["languages"].items():
        body, pats = by_language(d, lang), [f"**/{g}" for g in globs]
        out[f".claude/rules/adss-{lang}.md"] = f"---\npaths: {json.dumps(pats)}\n---\n\n{body}"
        out[f".cursor/rules/adss-{lang}.mdc"] = f"---\ndescription: 公司安全编码规范（{lang}）\nglobs: {','.join(pats)}\nalwaysApply: false\n---\n\n{body}"
    return out


def compile_all(d: dict) -> dict[str, str]:
    return {"claude/CLAUDE.md": core(d), "codex/AGENTS.md": block(d), "team-rules/cursor-and-copilot.md": core(d),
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

def _state(f: Found, name: str, have: str | None, want: str, sev: Severity = HIGH) -> None:
    if have is None:
        f.add("H030", sev, "没有公司安全编码规范", name, "", "DEV-02")
    elif want.strip() not in have:
        f.add("H031", sev, "规范被改动，或者不是当前版本", name, "", "DEV-02")


def check_repo(d: dict, root: Path) -> Found:
    f = Found()
    text = lambda n: read(_safe(root, n)) if _safe(root, n).is_file() else None
    _state(f, "AGENTS.md", text("AGENTS.md"), block(d))
    for name, want in repo_files(d).items():
        _state(f, name, text(name), want, MED)
    return f


def check_host(d: dict, home: Path | None = None, managed: Path | None = None) -> tuple[Found, list[str]]:
    """The files that the agents on this machine load. It cannot see what a running session has in its context."""
    f, home = Found(), home or Path.home()
    managed = managed or Path(MANAGED["darwin" if sys.platform == "darwin" else "linux"])
    have = [p.read_text("utf-8", "replace") for p in [managed / "CLAUDE.md"] if p.is_file()]
    try:
        have.append(json.loads((managed / "managed-settings.json").read_text("utf-8")).get("claudeMd") or "")
    except (OSError, ValueError, AttributeError):
        pass
    _state(f, str(managed / "CLAUDE.md"), "\n".join(have) if any(have) else None, core(d))
    over, agents = home / ".codex/AGENTS.override.md", home / ".codex/AGENTS.md"
    if over.is_file():
        f.add("H032", HIGH, "AGENTS.override.md 使 Codex 不读取公司规范", str(over), "", "DEV-02")
    _state(f, str(agents), agents.read_text("utf-8", "replace") if agents.is_file() else None, block(d))
    return f, ["Codex 的用户级文件可以被员工修改，所以要定期检查；Cursor 和 Copilot 的团队规则在各自的管理后台，这里看不到"]


# ---------- the same rules on code ----------

def language(d: dict, path: str) -> str | None:
    return next((k for k, globs in d["languages"].items() if any(fnmatch(Path(path).name.lower(), g) for g in globs)), None)


def excepted(d: dict, rule: str, path: str, project: str = "") -> bool:
    return any(x["rule"] == rule and fnmatch(path, x["path"]) and x.get("project", project) == project and x["until"] >= today() for x in d.get("exceptions") or [])


def check_lines(d: dict, path: str, lines: list[tuple[int, str]]) -> list[Finding]:
    """Lines as (number, text). In a test a finding is not worth stopping for, so it is medium at most."""
    lang, out = language(d, path), []
    if not lang:
        return out
    worst = MED if TEST.search(path) else Severity.CRITICAL
    for r in d["rules"]:
        for c in r.get("checks") or []:
            for n, t in lines if c["lang"] == lang else []:
                code = code_part(path, t)
                if code.strip() and c["rx"].search(code if c.get("code") else t):
                    out.append(Finding(r["id"], min(c["sev"], worst), r["title"], path, n, t.strip(), "OUT-07"))
    best = {}
    for x in out:  # a strict and a loose form of one rule can match the same line
        if (k := (x.rule, x.line)) not in best or best[k].severity < x.severity:
            best[k] = x
    return list(best.values())


def fix(d: dict, rule: str) -> str:
    if rule.startswith("SEC-"):
        rule = "CS06"
    return next((r["rule"] for r in d["rules"] if r["id"] == rule), "")


def feedback(d: dict, changed: dict[str, list[tuple[int, str]]], least: Severity = MED) -> list[Finding]:
    """For the hooks: rules and secrets in new lines."""
    out = []
    for path, lines in changed.items():
        out += check_lines(d, path, lines)
        for x, _ in scan_lines("\n".join(t for _, t in lines), path) if lines else []:
            x.line = lines[min(x.line, len(lines)) - 1][0]
            out.append(x)
    return [x for x in out if x.severity >= least and not excepted(d, x.rule, x.file)]


def message(d: dict, found: list[Finding]) -> str:
    """Rule and advice only. The line itself can hold a secret or text that someone else wrote."""
    out = [f"- {x.file}:{x.line} 违反 {x.rule} {x.title}。{fix(d, x.rule)}" for x in found[:10]]
    return "刚写的代码不符合公司安全编码规范，请现在修改：\n" + "\n".join(out) + (f"\n还有 {len(found) - 10} 处" if len(found) > 10 else "")


def scan_tree(d: dict, root: Path) -> tuple[Found, list[str]]:
    f, base, n = Found(), root if root.is_dir() else root.parent, 0
    for p in files(root, *(g for gs in d["languages"].values() for g in gs), limit=20_000):
        n += 1
        rel = p.relative_to(base).as_posix()
        f += feedback(d, {rel: list(enumerate(read(p).splitlines(), 1))}, LOW)
    manual = [r["id"] for r in d["rules"] if not r.get("checks") and r["id"] != "CS06"]
    return f, [f"检查了 {n} 个文件", f"这里不能检查的规则：{'、'.join(manual)}。它们由变更闸门、模型审计和人判断"]


def arguments(p) -> None:
    s = p.add_subparsers(dest="action", required=True)
    x = s.add_parser("compile", help="生成各工具读取的文件，由 MDM 或管理后台下发")
    x.add_argument("--out", type=Path, required=True)
    s.add_parser("sync", help="把规范写入一个仓库").add_argument("path", type=Path)
    x = s.add_parser("check", help="检查仓库或本机的规范是否存在并且是当前版本")
    x.add_argument("path", type=Path, nargs="?"), x.add_argument("--host", action="store_true", help="检查本机，不检查仓库")
    s.add_parser("scan", help="用规范检查代码").add_argument("path", type=Path)
    for x in s.choices.values():
        x.add_argument("--standard", type=Path, help="公司的规范文件；默认用 ADSS_STANDARD 或自带的示例")

    def go(a) -> int:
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
        return conclude(f, "codestd", "本机" if a.host else str(a.path), notes=[f"规范版本 {d['version']}", *notes])
    p.set_defaults(fn=go)
