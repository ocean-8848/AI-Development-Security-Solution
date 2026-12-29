"""Check the result of a security review without trusting the reviewer: scope from Git, quotes from the files, proof for serious findings.
Standard library only. Exit code 0: consistent. 1: the review must be corrected. 2: cannot check."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

SEVERITY, VERDICT, STATE = ("low", "medium", "high", "critical"), ("confirmed", "needs_validation", "rejected"), ("checked", "not_checked")


def changed(repo: Path, base: str) -> set[str]:
    if not base or base.startswith("-"):
        raise ValueError("base 无效")
    r = subprocess.run(["git", "-C", str(repo), "diff", "--name-only", "-z", "--diff-filter=d", f"{base}...HEAD", "--"], capture_output=True, text=True)
    if r.returncode:
        raise ValueError(f"git diff 失败：{r.stderr.strip()[:200]}")
    return {x for x in r.stdout.split("\0") if x}


def inside(repo: Path, name: object) -> Path | None:
    p = (repo / str(name)).resolve()
    return p if name and p.is_relative_to(repo.resolve()) and p.is_file() else None


def check(review: dict, repo: Path, scope: set[str]) -> list[str]:
    errors = []
    cover = {c.get("file"): c for c in review.get("coverage", [])}
    errors += [f"范围中的文件没有覆盖记录：{f}" for f in sorted(scope - set(cover))]
    for f, c in cover.items():
        if c.get("state") not in STATE:
            errors.append(f"{f}：state 无效")
        elif c["state"] == "not_checked" and not str(c.get("note", "")).strip():
            errors.append(f"{f}：没有检查，但是没有写原因")
    for i, x in enumerate(review.get("findings", []), 1):
        where, p = f"发现 {i}（{x.get('file')}）", inside(repo, x.get("file"))
        if not p:
            errors.append(f"{where}：文件不存在")
            continue
        lines, n, q = p.read_text("utf-8", "replace").splitlines(), x.get("line"), str(x.get("quote", "")).strip()
        if not isinstance(n, int) or len(q) < 4 or not any(q in t for t in lines[max(0, n - 4):n + 3]):
            errors.append(f"{where}：第 {n} 行附近找不到引文")
        if x.get("severity") not in SEVERITY or x.get("verdict") not in VERDICT or not str(x.get("trigger", "")).strip():
            errors.append(f"{where}：severity、verdict 或 trigger 无效")
        elif x["verdict"] == "confirmed" and x["severity"] in ("high", "critical") and not inside(repo, x.get("proof")):
            errors.append(f"{where}：高危发现没有可用的 proof 文件")
    return errors


def main() -> int:
    a = argparse.ArgumentParser()
    a.add_argument("review", type=Path)
    a.add_argument("--repo", type=Path, default=Path("."))
    a = a.parse_args()
    try:
        review = json.loads(a.review.read_text("utf-8"))
        scope = changed(a.repo, str(review.get("base", "")))
        errors = check(review, a.repo, scope)
    except (OSError, ValueError, AttributeError, TypeError) as e:
        print(f"无法核对：{e}", file=sys.stderr)
        return 2
    if errors:
        print("\n".join(errors))
        return 1
    state = {c["file"]: c for c in review["coverage"]} if scope else {}
    skipped = [f for f in sorted(scope) if state[f]["state"] == "not_checked"]
    n = {v: sum(x["verdict"] == v for x in review.get("findings", [])) for v in VERDICT}
    print(f"范围 {len(scope)} 个文件，检查 {len(scope) - len(skipped)} 个，没有检查 {len(skipped)} 个\n发现：已确认 {n['confirmed']}，待验证 {n['needs_validation']}，已驳回 {n['rejected']}")
    for f in skipped:
        print(f"没有检查：{f}（{state[f]['note']}）")
    print("引文和覆盖记录已核对。这不表示代码没有漏洞，也不表示发现一定成立。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
