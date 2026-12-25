"""Shared parts of the configuration checks (K23, K25-K29, K31, K32): collect findings, print them, set the exit code."""
from __future__ import annotations

import json
import os
from pathlib import Path

import yaml

from .data_types import SKIP_DIRS, Finding, Severity, printable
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


def files(root: Path, *patterns: str, limit: int = 5000) -> list[Path]:
    """Regular files below root (or root itself) whose name matches one of the patterns. Symbolic links are not followed."""
    root = Path(root)
    if root.is_file():
        return [root]
    if not root.is_dir():
        raise FileNotFoundError(root)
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
    return [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]


def conclude(findings: list[Finding], component: str, target: str, fmt: str = "text", notes: list[str] = ()) -> int:
    """Exit code: 0 clean, 1 needs a person, 2 stop."""
    findings = sorted(findings, key=lambda f: (-f.severity, f.file, f.line))
    code = 2 if any(f.severity >= HIGH for f in findings) else 1 if any(f.severity == MED for f in findings) else 0
    run_id = new_id("RUN")  # a second run is a second result, also when it finds the same
    emit("check", component, run=run_id, target=printable(target), result=["pass", "review", "reject"][code], rules=sorted({f.rule for f in findings}))
    if fmt == "json":
        print(json.dumps({"run": run_id, "target": target, "result": ["pass", "review", "reject"][code], "findings": [f.to_dict() for f in findings],
                          "notes": list(notes)}, ensure_ascii=False, indent=2))
        return code
    print(f"{['✅ 通过', '🟡 需要人工评审', '⛔ 不通过'][code]}  {printable(target)}  （{len(findings)} 条发现）")
    for f in findings:
        print(f"   [{f.severity.name}] {f.rule} {f.title}  {printable(f.file)}:{f.line}  ({f.control})" + (f"\n        {f.evidence}" if f.evidence else ""))
    for n in notes:
        print(f"   [说明] {n}")
    return code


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
