"""Shared parts of the configuration checks (K23, K25-K29, K31, K32): collect findings, print them, set the exit code."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import quote

from . import config_files, result_outlet
from .data_types import SKIP_DIRS, Finding, Severity, existing, printable
from .state_store import emit, new_id

LOW, MED, HIGH, CRIT = Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL
SKIP = SKIP_DIRS | {"venv", "vendor", ".terraform"}


class Found(list):
    """A list of findings for one file or target."""

    def add(self, rule: str, sev: Severity, title: str, file: str, evidence: object = "", control: str = "", line: int = 1) -> None:
        self.append(Finding(rule, sev, title, str(file), line, printable(str(evidence)), control))


def line_of(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def service_line(text: str, name: str) -> int:
    """The line where a Compose service starts, not an earlier volume or value with the same name."""
    start = re.search(r"(?m)^services\s*:", text)
    m = re.compile(rf"(?m)^[ \t]+[\"']?{re.escape(name)}[\"']?[ \t]*:").search(text, start.end() if start else 0)
    return text.count("\n", 0, m.start()) + 1 if m else line_of(text, f"{name}:")


def files(root: Path, *patterns: str, limit: int = 5000) -> list[Path]:
    """Regular files below root (or root itself) whose name matches one of the patterns. Symbolic links are not followed."""
    root = existing(root)
    if root.is_file():
        if not root.stat().st_size:  # one file that somebody named: an empty one is a mistake in the call
            raise ValueError(f"{root} 是空文件，没有内容可检查。核对路径，或者先生成这个文件")
        return [root]
    if not root.is_dir():
        raise ValueError(f"既不是文件，也不是目录：{root}")
    out = []
    for cur, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        out += [p for n in sorted(names) if any(Path(n).match(g) for g in patterns) and not (p := Path(cur) / n).is_symlink()]
        if len(out) > limit:
            raise ValueError(f"文件超过 {limit} 个，请缩小范围")
    return out


def read(p: Path, limit: int = 5_000_000) -> str:
    if p.stat().st_size > limit:
        raise ValueError(f"文件过大：{p}")
    return p.read_text("utf-8", "replace")


def yaml_docs(text: str) -> list[dict]:
    """The documents of a file that somebody else wrote. Raises yaml.YAMLError, also for one that is made to grow without end."""
    return config_files.documents(text)


RESULTS = ("pass", "review", "reject")  # the exit code of a check is the place in this list


_NOTHING = re.compile(r"检查了 0 [个处份]")  # the note with which every check says how much it read


def nothing_read(notes: list[str]) -> bool:
    """A folder without a file of the kind that the check reads. That is normal in a pipeline for many repositories, and it is no evidence that something is safe."""
    return any(_NOTHING.match(n) for n in notes)


def outcome(target: str, code: int, findings: list[Finding], notes: list[str] = (), run: str = "", **more) -> dict:
    """What every check prints with --format json. The first six fields are the same everywhere; `more` belongs to one check.
    ai-asset-registry record-check and endpoint-inventory --check-result read it."""
    return {"report_version": 1, "run": run or new_id("RUN"), "target": target, "result": RESULTS[code], "findings": [f.to_dict() for f in findings], "notes": list(notes), **more}


def outcome_of(d: object) -> dict:
    """The result of a check that comes back from a file. Raises ValueError that says which field is not there.
    A report of another program may leave `result` out: then its findings decide."""
    if not isinstance(d, dict):
        raise ValueError("最外层是列表，这是 0.2.0 以前的扫描结果。用现在的版本重新运行这次检查" if isinstance(d, list) else "最外层要是一个对象")
    if d.get("report_version", 1) != 1:
        raise ValueError(f"不认识 report_version {d['report_version']}。升级读取结果的工具")
    if not isinstance(d.get("target"), str) or d.get("result", RESULTS[0]) not in RESULTS or not isinstance(d.get("findings"), list):
        raise ValueError(f"要有 target（文字）、result（{'、'.join(RESULTS)}）和 findings（列表）。它是检查类命令加 --format json 的输出，见 products/README.md 的“检查结果的 JSON”")
    if d.get("result") == RESULTS[0] and not d["findings"] and nothing_read([str(n) for n in d.get("notes") or []]):
        raise ValueError("这次检查没有读到任何内容，不能作为通过的依据。核对检查的路径，再运行一次")
    return d


def conclude(findings: list[Finding], component: str, target: str, fmt: str = "text", notes: list[str] = (), version: str = "", **more) -> int:
    """Exit code: 0 clean, 1 needs a person, 2 stop. The result also goes to the outlet, so a tool that ends with this line is connected.
    `version`: which state of the target was checked, such as a commit. `more`: fields of one check, for the JSON and the envelope."""
    findings = sorted(findings, key=lambda f: (-f.severity, f.file, f.line))
    code = 2 if any(f.severity >= HIGH for f in findings) else 1 if any(f.severity == MED for f in findings) else 0
    run_id = new_id("RUN")  # a second run is a second result, also when it finds the same
    emit("check", component, run=run_id, target=printable(target), result=RESULTS[code], rules=sorted({f.rule for f in findings}))
    result_outlet.publish(lambda: result_outlet.from_check(run_id, component, target, RESULTS[code], findings, version, notes=[printable(n, 300) for n in notes], **more))
    if fmt == "json":
        print(json.dumps(outcome(target, code, findings, notes, run_id, **more), ensure_ascii=False, indent=2))
        return code
    empty = not findings and nothing_read(notes)
    print(f"{'⚪ 没有内容可检查，不表示通过' if empty else ['✅ 通过', '🟡 需要人工评审', '⛔ 不通过'][code]}  {printable(target)}  （{len(findings)} 条发现）")
    for f in findings:
        print(f"   [{f.severity.name}] {f.rule} {f.title}  {printable(f.file)}:{f.line}  ({f.control})" + (f"\n        {f.evidence}" if f.evidence else ""))
    for n in notes:
        print(f"   [说明] {n}")
    return code


LEVELS = {CRIT: "error", HIGH: "error", MED: "warning", LOW: "note"}


def sarif(findings: list[tuple[Finding, str]], program: str) -> dict:
    """SARIF 2.1.0 for a code host. `findings`: each one with its path as the host knows it, from the root of the repository."""
    rules, results = {}, []
    for f, path in findings:
        rules.setdefault(f.rule, {"id": f.rule, "shortDescription": {"text": f.title}})
        results.append({"ruleId": f.rule, "level": LEVELS[f.severity], "message": {"text": f"{f.title}：{f.evidence}（{f.control}）"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(path)}, "region": {"startLine": f.line}}}]})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": {"name": program, "rules": list(rules.values())}}, "results": results}]}


def path_check(p, check, component: str, *extra) -> None:
    """The arguments of a command that runs `check(path, args) -> findings` or `(findings, notes)` on one path."""
    p.add_argument("path", type=Path)
    p.add_argument("--format", choices=["text", "json"], default="text")
    for flag, kw in extra:
        p.add_argument(flag, **kw)

    def run(a) -> int:
        r = check(a.path, a)
        found, notes = r if isinstance(r, tuple) else (r, [])
        return conclude(found, component, str(a.path), a.format, notes)
    p.set_defaults(fn=run)
