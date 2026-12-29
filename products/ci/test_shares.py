"""Splits the tests into shares that run at the same time on several computers. Prints the test files of one share.

    uv run pytest $(python ci/test_shares.py 1/4)

Every file that pytest finds is in exactly one share, so a new file needs no change here. tests/integration/test_test_shares.py checks this and the workflow."""
from __future__ import annotations

import sys
import tomllib
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]


def files(top: Path = TOOLS) -> list[str]:
    """The largest first, so that the shares take about the same time."""
    places = tomllib.loads((top / "pyproject.toml").read_text("utf-8"))["tool"]["pytest"]["ini_options"]["testpaths"]
    found = {p for d in places for name in ("test_*.py", "*_test.py") for p in (top / d).rglob(name)}
    return [p.relative_to(top).as_posix() for p in sorted(found, key=lambda p: (-p.stat().st_size, p.as_posix()))]


def share(number: int, of: int, top: Path = TOOLS) -> list[str]:
    if not 1 <= number <= of:
        raise ValueError(f"没有第 {number} 份，一共 {of} 份")
    if not (mine := files(top)[number - 1::of]):
        raise ValueError(f"第 {number} 份没有测试文件")  # pytest without a file would run everything
    return mine


if __name__ == "__main__":
    try:
        number, of = map(int, sys.argv[1].split("/"))
        print(*share(number, of), sep="\n")
    except (IndexError, ValueError) as e:
        sys.exit(f"用法：python ci/test_shares.py 1/4。{e}")
