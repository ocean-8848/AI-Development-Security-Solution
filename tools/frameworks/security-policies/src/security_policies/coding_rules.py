"""The secure coding standard of the company: read and check the file, write out its rules for a coding agent, and apply the same rules to lines of code.

The baseline, the hooks and the review of changes use it. The files on disk and the command are in development_review/coding_standard.py."""
from __future__ import annotations

import os
import re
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

STANDARD = Path(__file__).parent / "resources/secure_coding_standard.yaml"  # the example that comes with the tool
CORE_BYTES = 12_000  # Codex stops reading instruction files at 32 KiB in total, and a long file is followed less well


OLD_PLACE = re.compile(r"src/\w+/(resources/secure_)?coding_standard\.yaml$")  # where older versions kept the example


@config_files.named
def load(path: Path | str | None = None) -> dict:
    """The standard, validated. Order: argument, ADSS_STANDARD, the example that comes with the tool."""
    path = Path(path or os.environ.get("ADSS_STANDARD") or STANDARD)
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
