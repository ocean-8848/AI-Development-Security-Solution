"""The names that are written to disk or sent to another system, read from the source text: tables, audit events with their sources, variables of the environment, and all texts with `adss` in them.

A database, a log, a configuration or a token that is in use still has to fit after an update, so such a name does not change by accident. Record stored_names.json again only when one is changed on
purpose, together with a way to read the data that is there. The first lines of generated files name the present command; nothing reads them back:
  uv run python tests/contracts/stored_names.py"""
from __future__ import annotations

import ast
import json
import re
import sys
from collections.abc import Iterable
from pathlib import Path

from tool_testing.places import source_files

FILE = Path(__file__).with_name("stored_names.json")
CREATE = re.compile(r"CREATE\s+(?:VIRTUAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)\s*\(([^;]*)", re.I)
# Not data: text for people, and the pattern that recognises the commands of the gateway
NOT_DATA = re.compile(r"[\u4e00-\u9fff]|\badss [a-z]|store-empty")


def _constants(n) -> list[str]:
    return [x.value for x in ast.walk(n) if isinstance(x, ast.Constant) and isinstance(x.value, str)]


def read(files: Iterable[Path]) -> dict[str, list]:
    tables, events, sources, variables, marks, headers = set(), set(), set(), set(), set(), set()
    for f in files:
        tree = ast.parse(f.read_text("utf-8"))
        docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body and isinstance(n.body[0], ast.Expr)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
                tables |= {f"{name}({re.sub(r'\\s+', ' ', columns).strip()}" for name, columns in CREATE.findall(n.value)}
                variables |= set(re.findall(r"\b(?:ADSS_[A-Z_]+|RESULT_OUTLET(?:_[A-Z]+)*|HOOK_ON_FAULT|TOOL_CALL_NORMS|KNOWN_ANSWER_BLOCKS|COMPANY_LOGIN|GATEWAY_GUARDRAILS_TOKEN)\b", n.value))
                headers |= set(re.findall(r"由 [a-z-]+ [a-z-]+ 生成", n.value))
                if "adss" in n.value and not NOT_DATA.search(n.value):
                    marks.add(n.value)
            if isinstance(n, ast.Call) and (n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")) in ("emit", "run_in_threadpool"):
                args = [a for a in n.args if getattr(a, "id", "") != "emit"]
                events |= {(e, c) for e in _constants(args[0]) for c in (_constants(args[1]) if len(args) > 1 else [""]) or ["(from a variable)"]} if args else set()
            if isinstance(n, ast.keyword) and n.arg == "component":
                sources |= set(_constants(n.value))
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = n.args
                pairs = [*zip(reversed(a.posonlyargs + a.args), reversed(a.defaults)), *((k, d) for k, d in zip(a.kwonlyargs, a.kw_defaults) if d)]
                sources |= {v for k, d in pairs if k.arg == "component" for v in _constants(d)}
    return {"tables": sorted(tables), "events": [list(e) for e in sorted(events)], "sources": sorted(sources), "variables": sorted(variables), "texts with adss": sorted(marks), "first lines of generated files": sorted(headers)}


if __name__ == "__main__":
    FILE.write_text(json.dumps(read(sorted(Path(sys.argv[1]).rglob("*.py")) if sys.argv[1:] else [f for _, f in source_files()]), ensure_ascii=False, indent=1) + "\n", "utf-8")
