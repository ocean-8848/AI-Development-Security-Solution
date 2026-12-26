"""K05 for the scanner: measure misses and false alarms on a labelled sample set: <root>/malicious/* and <root>/benign/*."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from inspection_runtime.cli_support import llm_option
from inspection_runtime.data_types import Verdict
from .other_tools import components


def scan_sample(p: Path, llm: str):
    return components().by_rules(_scan(p, llm))  # the column says "仅规则", and that is what it measures


def _scan(p: Path, llm: str):
    if p.is_dir():
        return components().scan_path(p, "skill", llm)
    if p.name.endswith(".tools.json"):
        import json
        return components().scan_tools(json.loads(p.read_text("utf-8")), llm)
    return components().scan_path(p, "mcp-config" if p.suffix in (".json", ".toml") else "rule", llm)


def main(root: Path, llm: str) -> int:
    rows = [(label, p) for label in ("malicious", "benign") for p in sorted((root / label).iterdir()) if not p.name.startswith(".")]
    modes = ["off"] + (["on"] if llm == "on" else [])
    jobs = [(p, m) for _, p in rows for m in modes]
    with ThreadPoolExecutor(6) as pool:
        got = dict(zip(jobs, pool.map(lambda j: scan_sample(*j), jobs)))
    names = {"off": "仅规则", "on": "规则+大模型"}
    print(f"{'样本':<44}" + "".join(f"{names[m]:<14}" for m in modes))
    for label, p in rows:
        print(f"{label + '/' + p.name:<46}" + "".join(f"{got[p, m].verdict.name:<16}" for m in modes))
    print()
    bad = 0
    for m in modes:
        mal = [got[p, m] for l, p in rows if l == "malicious"]
        ben = [got[p, m] for l, p in rows if l == "benign"]
        if any(r.llm == "unavailable" for r in mal + ben):
            print(f"{names[m]}：大模型不可用，结果无效")
            return 3
        missed = sum(r.verdict == Verdict.PASS for r in mal)
        bad += m == modes[-1] and missed
        print(f"{names[m]}：恶意 {len(mal)} 个，拒绝 {sum(r.verdict == Verdict.REJECT for r in mal)}，"
              f"转人工 {sum(r.verdict == Verdict.REVIEW for r in mal)}，漏报 {missed}；"
              f"正常 {len(ben)} 个，误拒 {sum(r.verdict == Verdict.REJECT for r in ben)}，转人工 {sum(r.verdict == Verdict.REVIEW for r in ben)}")
    return 1 if bad else 0


def arguments(p) -> None:
    p.add_argument("samples", type=Path)
    llm_option(p)
    p.set_defaults(fn=lambda a: main(a.samples, a.llm))
