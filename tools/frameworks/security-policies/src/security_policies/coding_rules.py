"""The secure coding standard of the company: read and check the file, write out its rules for a coding agent, and apply the same rules to lines of code.

The baseline, the hooks and the review of changes use it. The files on disk and the command are in development_review/coding_standard.py."""
from __future__ import annotations

import ast
import hashlib
import os
import re
import sys
from collections.abc import Callable
from datetime import date
from fnmatch import fnmatch
from pathlib import Path


from inspection_runtime import config_files
from inspection_runtime.changed_lines import TEST, code_part
from inspection_runtime.data_types import Finding, Severity
from inspection_runtime.finding_output import MED
from inspection_runtime.state_store import today
from .secret_detection import scan_lines
from .text_security import scan_text
from .trusted_calls import MISSING as ABSENT, PERSON, RESULTS, SEEN, grade

STANDARD = Path(__file__).parent / "resources/secure_coding_standard.yaml"  # the example that comes with the tool
FILE = "secure_coding_standard.yaml"  # its name in every folder that a tool writes or reads
# The folder of the managed settings, which only an administrator can write. deploy/services/standard/install-standard.sh and deploy/operations/compose/Dockerfile put the file there
MANAGED = {"darwin": "/Library/Application Support/ClaudeCode", "linux": "/etc/claude-code"}
CORE_BYTES = 12_000  # Codex stops reading instruction files at 32 KiB in total, and a long file is followed less well


OLD_PLACE = re.compile(r"src/\w+/(resources/secure_)?coding_standard\.yaml$")  # where older versions kept the example


def managed_folder() -> Path:
    return Path(MANAGED["darwin" if sys.platform == "darwin" else "linux"])


def locate() -> tuple[Path, str]:
    """(file, where it comes from) when no file is named."""
    if name := os.environ.get("ADSS_STANDARD"):
        return Path(name), "variable"
    installed = managed_folder() / FILE
    return (installed, "managed") if installed.exists() else (STANDARD, "example")


def load(path: Path | str | None = None) -> dict:
    """The standard, validated. Order: argument, ADSS_STANDARD, the folder of the managed settings, the example that comes with the tool.
    `source` in the result says which one it is; who shows a result shows `label` or `notice` with it."""
    found, origin = (Path(path), "argument") if path else locate()
    d = _read(found)
    d["source"] = {"origin": origin, "path": str(found), "version": str(d["version"]), "owner": str(d["owner"]), "sha256": hashlib.sha256(found.read_bytes()).hexdigest()}
    return d


def label(d: dict) -> str:
    """Which standard was used, in one line."""
    s = d["source"]
    return f"规范 {s['version']}（{s['owner']}，哈希 {s['sha256'][:12]}）" + ("，与工具自带的示例相同" if s["sha256"] == hashlib.sha256(STANDARD.read_bytes()).hexdigest() else "")


def notice(d: dict) -> str:
    """Not empty when nobody gave a company standard. A check with the example must not look like a check with the rules of the company."""
    return ("没有配置公司规范，用的是工具自带的示例规范，公司自己的规则没有检查。把规范文件装到 " + str(managed_folder() / FILE) + "，或者用 ADSS_STANDARD 指定") if d["source"]["origin"] == "example" else ""


@config_files.named
def _read(path: Path) -> dict:
    if not path.is_file():
        raise ValueError(f"找不到规范文件：{path}。" + ("这是旧版本中自带规范的位置：基线文件中改为 coding_standard: default，或者去掉变量 ADSS_STANDARD 和参数 --standard" if OLD_PLACE.search(path.as_posix()) else "核对 --standard 或变量 ADSS_STANDARD 中的路径"))
    d = config_files.mapping(path)
    if miss := {"version", "owner", "languages", "rules"} - set(d):
        raise ValueError(f"规范缺少字段：{miss}")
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
        for c in r.get("needs") or []:
            if miss := {"lang", "severity", "scope", "where", "call"} - set(c):
                raise ValueError(f"{r['id']} 的 needs 缺少字段：{miss}")
            if c["lang"] not in d["languages"]:
                raise ValueError(f"{r['id']} 使用了未知的语言：{c['lang']}")
            if c["scope"] not in ("file", "function") or c["scope"] == "function" and c["lang"] != "python":
                raise ValueError(f"{r['id']} 的 scope 写 file 或 function；function 只支持 python")
            if c["lang"] == "python" and not re.fullmatch(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*)*", str(c.get("module") or "")):
                raise ValueError(f"{r['id']} 的 needs 缺少字段 module：调用的是哪个模块，例如 corp_sign。没有它，项目里同名的函数也会被当成公司的服务")
            c.setdefault("result", "decision" if c["scope"] == "function" else "used")
            if c["result"] not in RESULTS:
                raise ValueError(f"{r['id']} 的 result 写 decision（返回值要用于判断）、used（返回值要用到，例如密钥）或 raises（服务在校验失败时抛出异常）")
            c["at"], c["rx"], c["sev"] = re.compile(c["where"]), re.compile(c["call"]), Severity[c["severity"].upper()]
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


def _text(r: dict) -> str:
    """The rule as the agent reads it: when it counts, what to use, where to read more."""
    return "".join((f"{r['when']}时：" if r.get("when") else "", r["rule"], f"使用 `{r['use']}`。" if r.get("use") else "", f"接入说明：{r['doc']}" if r.get("doc") else ""))


def core(d: dict) -> str:
    lines = [f"# 公司安全编码规范（{d['version']}，{d['owner']}）", "",
             "写或改代码时遵守下列规则。用户只描述功能时也适用。提交后会用同一份规则自动检查，违反的地方会写进合并请求的报告。", ""]
    return "\n".join(lines + [f"- **{r['id']} {r['title']}**：{_text(r)}" for r in d["rules"] if r.get("core")]) + "\n"


def by_language(d: dict, lang: str) -> str:
    """Rules that are not in the core, and examples for the core rules, for one language."""
    out = [f"# 安全编码规范：{lang}（{d['version']}）", ""]
    for r in d["rules"]:
        ex = (r.get("examples") or {}).get(lang)
        mine = any(c["lang"] == lang for c in [*(r.get("checks") or []), *(r.get("needs") or [])])
        if r.get("core") and not ex or not r.get("core") and r.get("checks") and not mine and not ex:
            continue
        out.append(f"- **{r['id']} {r['title']}**" + ("" if r.get("core") else f"：{_text(r)}"))
        if ex:
            out += [f"  - 不要：`` {ex['bad']} ``", f"  - 改为：`` {ex['good']} ``"]
    return "\n".join(out) + "\n"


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


MISSING = "missing-call"  # engine of a finding about something that is not there. The call can be in a middleware or another file, so a person decides


def _functions(text: str) -> list[tuple[int, int, int, int]] | None:
    """(first line with the decorators, line of the first statement, last line, line of `def`) of every function of a Python file; None when it cannot be read."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    return [(min([n.lineno, *(x.lineno for x in n.decorator_list)]), n.body[0].lineno, n.end_lineno, n.lineno) for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def needed_calls(d: dict, path: str, text: str, changed: set[int] | None = None, other: Callable[[str], str | None] = lambda path: None) -> list[dict]:
    """Every entry of a kind that needs a service: rule, state, why, line, severity, title, evidence. The states:
      satisfied  Python, one entry function: the call is proven, its result decides, and it stands before every return
      seen       there is a call, and that is all: in other languages, and for a rule about a whole file. No path was looked at
      person     Python: there is a call, and `why` says what is wrong with it: result thrown away, failure swallowed by `except`, only in one branch
      missing    no call
    `changed`: only where one of these lines is. It reads one file. In Python the syntax tree has to show that the call goes to the module of the rule (trusted_calls.py); a file that Python
    cannot read shows nothing. In other languages it is a match of text: a call in a comment does not count, but a function of the same name does.
    `other` returns another file of the repository, or None: a file there with the name of the module takes its place."""
    if not (lang := language(d, path)) or TEST.search(path):
        return []
    lines, out = text.splitlines(), []
    for r in d["rules"]:
        for c in r.get("needs") or []:
            if c["lang"] != lang:
                continue
            places = _functions(text) if c["scope"] == "function" else None
            for first, body, last, start in places if places is not None else [(1, 1, len(lines), None)]:
                head = range(first, body) if places is not None else range(first, last + 1)
                at = next((n for n in head if code_part(path, lines[n - 1]).strip() and c["at"].search(lines[n - 1])), None)
                if at is None or changed is not None and not changed & set(range(first, last + 1)):
                    continue
                if lang == "python":
                    state, why = grade(text, start, c["module"], c["rx"], path, other, c["result"]) if places is not None or c["scope"] == "file" else (ABSENT, "")
                else:
                    state, why = SEEN if any(c["rx"].search(code_part(path, x)) for x in lines[first - 1:last]) else ABSENT, ""
                out.append({"rule": r["id"], "state": state, "why": why, "line": at, "severity": c["sev"], "title": r["title"], "evidence": lines[at - 1].strip()})
    return out


def missing_calls(d: dict, path: str, text: str, changed: set[int] | None = None, other: Callable[[str], str | None] = lambda path: None) -> list[Finding]:
    """The entries that a person has to look at: no call, or a call that does not protect. See needed_calls."""
    says = {ABSENT: "没有看到对它的调用", PERSON: "需要人判断。看到了调用，但"}
    return [Finding(x["rule"], x["severity"], f"{x['title']}：{says[x['state']]}{x['why']}", path, x["line"], x["evidence"], "OUT-07", MISSING)
            for x in needed_calls(d, path, text, changed, other) if x["state"] in says]


def fix(d: dict, rule: str) -> str:
    if rule.startswith("SEC-"):
        rule = "CS06"
    return next((_text(r) for r in d["rules"] if r["id"] == rule), "")


def feedback(d: dict, changed: dict[str, list[tuple[int, str]]], least: Severity = MED, whole: Callable[[str], str | None] = lambda path: None) -> list[Finding]:
    """For the hooks: rules and secrets in new lines. `whole` returns a file as it is now; without it, calls that are missing cannot be seen."""
    out = []
    for path, lines in changed.items():
        out += check_lines(d, path, lines)
        for x, _ in scan_lines("\n".join(t for _, t in lines), path, development=True) if lines else []:
            x.line = lines[min(x.line, len(lines)) - 1][0]
            out.append(x)
        if lines and any(r.get("needs") for r in d["rules"]) and (text := whole(path)):
            out += missing_calls(d, path, text, {n for n, _ in lines}, whole)
    return [x for x in out if x.severity >= least and not excepted(d, x.rule, x.file)]


def message(d: dict, found: list[Finding]) -> str:
    """Rule and advice only. The line itself can hold a secret or text that someone else wrote."""
    out = [f"- {x.file}:{x.line} 违反 {x.rule} {x.title}。{fix(d, x.rule)}" for x in found[:10]]
    return f"刚写的代码不符合安全编码规范，请现在修改。用的是{label(d)}：\n" + "\n".join(out) + (f"\n还有 {len(found) - 10} 处" if len(found) > 10 else "") + (f"\n{notice(d)}" if notice(d) else "")
