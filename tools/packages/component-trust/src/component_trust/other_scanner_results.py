"""K03 the SARIF file of another scanner, beside the own scan. It can only add: a finding, or a reason why a person has to look.

First for Cisco skill-scanner (read in its source, version 2.3.4: skill_scanner/core/reporters/sarif_reporter.py). It writes executionSuccessful=true in every file and says neither which
folders it skipped nor which analyzers failed. So a file without results proves nothing, unless it lists what was read (`artifacts`)."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote, urlsplit

from inspection_runtime.data_types import Finding, Report, Severity, existing, printable

KIND = "other-scanner"
MAX_BYTES = 20_000_000
LEVELS = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW, "none": Severity.LOW}


def _dict(x: object) -> dict:
    return x if isinstance(x, dict) else {}


def _list(x: object) -> list:
    return x if isinstance(x, list) else []


def _text(x: object, limit: int = 200) -> str:
    return printable(x, limit) if isinstance(x, str) else ""


def _place(uri: str, root: Path) -> str | None:
    """The file below `root` that a result is about. The other program writes the path from its own working directory or from the component."""
    if not uri or urlsplit(uri).scheme:
        return None
    base = root.resolve() if root.is_dir() else root.resolve().parent
    for p in (Path.cwd() / unquote(uri), base / unquote(uri)):
        if ".." not in p.parts and p.is_file() and p.resolve().is_relative_to(base):
            return str(p.resolve().relative_to(base))
    return None


def _run(run: dict, root: Path, report: Report) -> None:
    driver = _dict(_dict(run.get("tool")).get("driver"))
    name = _text(driver.get("name"), 40) or "没有写名称的扫描器"
    default = {r["id"]: _dict(r.get("defaultConfiguration")).get("level") for r in map(_dict, _list(driver.get("rules"))) if isinstance(r.get("id"), str)}
    results, calls = run.get("results"), run.get("invocations", [])
    gap = lambda why: report.gaps.append(f"{name} 没有检查，或者没有检查完：{why}")
    if not isinstance(calls, list) or any(_dict(c).get("executionSuccessful") is not True for c in calls):
        gap("它没有写运行成功")
    if any(_dict(n).get("level") == "error" for c in _list(calls) for k in ("toolExecutionNotifications", "toolConfigurationNotifications") for n in _list(_dict(c).get(k))):
        gap("它报告了运行错误")
    if not isinstance(results, list):
        return gap("文件中没有结果")
    if not results and not (calls and _list(run.get("artifacts"))):
        gap("没有发现，也没有写读了哪些文件，不能证明检查过")
    elsewhere = silenced = 0
    for r in results:
        if not isinstance(r, dict):
            gap("有一条结果读不懂")
            continue
        rule = r.get("ruleId") if isinstance(r.get("ruleId"), str) else ""
        level = r.get("level", default.get(rule) or "warning")
        severity = LEVELS.get(level, Severity.MEDIUM) if isinstance(level, str) else Severity.MEDIUM
        if r.get("suppressions") and severity > Severity.LOW:  # its policy may come from the repository that is checked. A person decides, and not that file
            severity, silenced = Severity.MEDIUM, silenced + 1
        at = _dict(_dict(next(iter(_list(r.get("locations"))), None)).get("physicalLocation"))
        uri, line = _dict(at.get("artifactLocation")).get("uri"), _dict(at.get("region")).get("startLine")
        place = _place(uri, root) if isinstance(uri, str) else None
        elsewhere += place is None
        report.findings.append(Finding(f"{name}/{_text(rule, 80) or '没有编号'}", severity, f"{name} 的发现", printable(place or _text(uri) or "-"), line if type(line) is int and line > 0 else 1,
                                       _text(_dict(r.get("message")).get("text")), "SCM-03", KIND))
    if elsewhere:
        report.gaps.append(f"{name} 有 {elsewhere} 条结果说的文件不在这里：它检查的可能是另一份内容")
    if silenced:
        report.gaps.append(f"{name} 有 {silenced} 条发现被它自己的策略忽略，由人核对")


def read(path: Path, root: Path) -> Report:
    """One report for the whole file. What cannot be read is a gap and not an error, so the findings of the own scan are still shown."""
    report = Report(str(root), KIND, "")
    if existing(path).stat().st_size > MAX_BYTES:
        report.gaps.append(f"其他扫描器的结果过大，没有读：{printable(str(path))}")
        return report
    try:
        doc = _dict(json.loads(path.read_bytes()))
    except (ValueError, RecursionError):
        doc = {}
    runs = _list(doc.get("runs"))
    if doc.get("version") != "2.1.0" or not runs or not all(isinstance(r, dict) for r in runs):
        report.gaps.append(f"其他扫描器没有检查：{printable(str(path))} 不是完整的 SARIF 2.1.0，或者其中没有一次运行")
    for r in runs:
        if isinstance(r, dict):
            _run(r, root, report)
    return report
