"""Fails when a run of pytest skipped a test, ran none, or has a failure. For a job whose only purpose is a test that needs a real system: there, a skipped test is a missing result.

    pytest --junitxml=report.xml …; python ci/fail_when_skipped.py report.xml"""
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET


def problems(report: str) -> list[str]:
    cases = list(ET.parse(report).getroot().iter("testcase"))
    bad = [f"{c.get('name')}：{kind}" for c in cases for kind in ("skipped", "failure", "error") if c.find(kind) is not None]
    return bad if cases else ["没有运行任何测试"]


if __name__ == "__main__":
    try:
        found = problems(sys.argv[1])
    except (IndexError, OSError, ET.ParseError) as e:
        found = [f"读不出测试报告：{type(e).__name__}"]
    if found:
        sys.exit("\n".join(found))
