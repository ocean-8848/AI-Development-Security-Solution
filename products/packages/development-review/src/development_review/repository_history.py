"""One read-only Git command on a repository: its output as text, and an error when it fails."""
from __future__ import annotations

import subprocess
from pathlib import Path


def run_git(repo: Path, *a: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=off", *a], capture_output=True, text=True, errors="replace", timeout=120)
    if r.returncode:
        raise ValueError(f"git {a[0]} 失败：{r.stderr.strip()[:200]}")
    return r.stdout
