"""Benchmark for admission scanners of AI components (K03). See README.md in this folder.

    fetch   download the pinned public packages of manifest.json and check their hashes. Nothing is run.
    run     scan every labelled component and write one result line per component
    score   compare result files with the labels
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
import math
import shutil
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).parent
SAMPLES = HERE.parent / "samples" / "bench"
BAD = {"malicious": ("PASS",), "review": ("PASS",), "benign": ("REVIEW", "REJECT")}  # label -> verdicts that are wrong. "disputed" is not scored
VERDICTS = ("PASS", "REVIEW", "REJECT")


def natural() -> list[dict]:
    return json.loads((HERE / "manifest.json").read_text("utf-8"))["components"]


def authored() -> list[dict]:
    out = []
    for f in sorted(SAMPLES.glob("*/labels.yaml")):
        out += [{**x, "set": f.parent.name} for x in yaml.safe_load(f.read_text("utf-8"))]
    return out


def fetch_one(c: dict, cache: Path) -> Path:
    from component_trust.package_fetch import fetch
    dest = cache / hashlib.sha256(f"{c['eco']}:{c['name']}@{c['version']}".encode()).hexdigest()[:16]
    done = dest.with_suffix(".sha256")
    if done.exists() and done.read_text() == c["sha256"]:
        return dest
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    _, digest, _ = fetch(c["eco"], c["name"], c["version"], dest)
    if digest != c["sha256"]:
        shutil.rmtree(dest)
        raise RuntimeError(f"{c['name']}@{c['version']}：哈希与清单不一致")
    done.write_text(digest)
    return dest


def scan_one(job: tuple) -> dict:
    c, path, llm = job
    from component_trust import component_scan
    if c["kind"] == "tools":
        r = component_scan.scan_tools(json.loads((path / "tools.json").read_text("utf-8")), llm)
    else:
        file = {"rule": "rules.md", "mcp-config": "mcp.json"}.get(c["kind"])
        r = component_scan.scan_path(path / file if file else path, c["kind"], llm, use_cache=False)
    r = component_scan.by_rules(r)  # with the model off this measures the rules alone. `llm` in the result says so
    return {"id": c["id"], "set": c["set"], "verdict": r.verdict.name, "rules": sorted({f.rule for f in r.findings}), "gaps": len(r.gaps), "llm": r.llm}


def run(cache: Path, llm: str, jobs: int, sets: set[str] | None = None) -> list[dict]:
    todo = [(c, SAMPLES / c["set"] / c["id"], llm) for c in authored()]
    if cache.exists():
        todo += [(c, fetch_one(c, cache) / c.get("path", "."), llm) for c in natural()]
    todo = [t for t in todo if not sets or t[0]["set"] in sets]
    with cf.ProcessPoolExecutor(jobs) as pool:
        return sorted(pool.map(scan_one, todo), key=lambda r: (r["set"], r["id"]))


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% interval of a share. A small sample gives a wide one."""
    if not n:
        return 0.0, 1.0
    p, d = k / n, 1 + z * z / n
    mid, half = (p + z * z / (2 * n)) / d, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def score(results: list[dict], labels: list[dict]) -> dict:
    """Verdicts per set and label. A component without a result is an error, not a silent gap."""
    got = {(r["set"], r["id"]): r["verdict"] for r in results}
    out: dict[str, dict] = {}
    for c in labels:
        if c["label"] == "disputed":
            continue
        cell = out.setdefault(c["set"], {x: dict.fromkeys(VERDICTS, 0) for x in BAD})
        cell[c["label"]][got[c["set"], c["id"]]] += 1
    return out


def show(table: dict) -> None:
    for name, cell in table.items():
        for label, bad in BAD.items():
            n, k = sum(cell[label].values()), sum(cell[label][v] for v in bad)
            if n:
                lo, hi = wilson(k, n)
                print(f"{name:14} {label:9} n={n:<4}" + " ".join(f"{v}={cell[label][v]}" for v in VERDICTS) +
                      f"  {'误报（没有通过）' if label == 'benign' else '漏报（通过了）'} {k}/{n}，95% 区间 {lo:.0%}–{hi:.0%}")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("action", choices=["fetch", "run", "score"])
    p.add_argument("--cache", type=Path, default=HERE / ".cache", help="公共包的下载目录，不提交")
    p.add_argument("--llm", choices=["on", "off"], default="off", help="on 会把组件内容发送给你配置的模型")
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--set", action="append", help="只运行这个集合，可重复")
    p.add_argument("--out", type=Path, help="结果文件")
    a = p.parse_args()
    if a.action == "fetch":
        a.cache.mkdir(parents=True, exist_ok=True)
        with cf.ThreadPoolExecutor(a.jobs) as pool:
            print(f"已就绪 {len(list(pool.map(lambda c: fetch_one(c, a.cache), natural())))} 个组件")
        return 0
    if a.action == "run":
        results = run(a.cache, a.llm, a.jobs, set(a.set or ()) or None)
        if a.out:
            a.out.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in results), "utf-8")
    else:
        results = [json.loads(x) for x in a.out.read_text("utf-8").splitlines()]
    if any(r["llm"] == "off" for r in results):
        print("下面的结论只用规则，没有让大模型判断。扫描命令会把其中的 PASS 转人工")
    have = {r["set"] for r in results}
    show(score(results, [c for c in authored() + natural() if c["set"] in have]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
