"""K03 and K23 share one list of the files that an agent reads by itself: instruction_files.json.

The source is the table in handbook chapter 05, section 1.2; check.mjs compares the two.
rule: the client loads it as an instruction. config: the client takes settings, commands or hooks from it. A change to either needs a review (PDL-13).
context: a text for people that an agent often reads too. It is scanned, but it is no control file.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

PATTERNS: dict[str, list[str]] = json.loads((Path(__file__).parent / "resources/instruction_files.json").read_text("utf-8"))
NAMES = {"rule": "规则文件", "config": "Agent 配置", "context": "说明文件"}


def _regex(pattern: str) -> str:
    out = re.escape(pattern).replace(r"\*\*/", "(?:.*/)?").replace(r"\*\*", ".+").replace(r"\*", "[^/]*")
    return f"(?:^|/){out}$"


_KINDS = {k: re.compile("|".join(map(_regex, ps)), re.I) for k, ps in PATTERNS.items()}  # macOS and Windows ignore case, so this does too
CONTROL = re.compile("|".join(_regex(p) for k in ("rule", "config") for p in PATTERNS[k]), re.I)


def kind_of(path: str) -> str | None:
    """rule, config, context or None, for a path with forward slashes. The first list that matches counts."""
    return next((k for k, rx in _KINDS.items() if rx.search(path)), None)
