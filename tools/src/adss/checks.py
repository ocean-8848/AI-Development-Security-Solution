"""Shared parts of the configuration checks (K23, K25-K29, K31, K32): collect findings, print them, set the exit code."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

import yaml

from .models import SKIP_DIRS, Finding, Severity, printable
from .store import emit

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


MAX_NODES = 500_000


def _bounded(root: yaml.Node) -> None:
    """Refuse a document whose aliases repeat themselves or grow into more nodes than any real manifest has."""
    size: dict[int, int] = {}

    def count(n: yaml.Node) -> int:
        if id(n) in size:
            if not size[id(n)]:
                raise yaml.YAMLError("别名引用了自己")
            return size[id(n)]
        size[id(n)] = 0                                      # in progress
        parts = [x for pair in n.value for x in pair] if isinstance(n, yaml.MappingNode) else n.value if isinstance(n, yaml.SequenceNode) else ()
        size[id(n)] = total = 1 + sum(map(count, parts))
        if total > MAX_NODES:
            raise yaml.YAMLError("别名展开后过大")
        return total
    count(root)


class _Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    """The safe loader, which also reads local tags as plain data: Compose has !reset and !override, GitLab has !reference."""


def _plain(loader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    return loader.construct_sequence(node, deep=True) if isinstance(node, yaml.SequenceNode) else node.value if node.value not in ("null", "~") else None


_Loader.add_multi_constructor("!", _plain)


def yaml_docs(text: str, bounded: bool = True) -> list[dict]:
    """Every document that is a mapping. Safe for hostile input: depth and expanded size have a limit."""
    out, loader = [], _Loader(text)
    try:
        while loader.check_node():
            node = loader.get_node()
            if bounded:
                _bounded(node)
            out.append(loader.construct_document(node))
    except RecursionError:
        raise yaml.YAMLError("嵌套过深") from None
    finally:
        loader.dispose()
    return [d for d in out if isinstance(d, dict)]


def conclude(findings: list[Finding], component: str, target: str, fmt: str = "text", notes: list[str] = ()) -> int:
    """Exit code: 0 clean, 1 needs a person, 2 stop."""
    findings = sorted(findings, key=lambda f: (-f.severity, f.file, f.line))
    code = 2 if any(f.severity >= HIGH for f in findings) else 1 if any(f.severity == MED for f in findings) else 0
    emit("check", component, target=printable(target), result=["pass", "review", "reject"][code], rules=sorted({f.rule for f in findings}))
    if fmt == "json":
        print(json.dumps({"target": target, "result": ["pass", "review", "reject"][code], "findings": [f.to_dict() for f in findings],
                          "notes": list(notes)}, ensure_ascii=False, indent=2))
        return code
    print(f"{['✅ 通过', '🟡 需要人工评审', '⛔ 不通过'][code]}  {printable(target)}  （{len(findings)} 条发现）")
    for f in findings:
        print(f"   [{f.severity.name}] {f.rule} {f.title}  {printable(f.file)}:{f.line}  ({f.control})" + (f"\n        {f.evidence}" if f.evidence else ""))
    for n in notes:
        print(f"   [说明] {n}")
    return code


def command(sub, name: str, help: str, check, component: str, *extra) -> None:
    """Add a subcommand `adss <name> <path>` that runs `check(path, args) -> findings` or `(findings, notes)`."""
    p = sub.add_parser(name, help=help)
    p.add_argument("path", type=Path)
    p.add_argument("--format", choices=["text", "json"], default="text")
    for flag, kw in extra:
        p.add_argument(flag, **kw)

    def run(a) -> int:
        r = check(a.path, a)
        found, notes = r if isinstance(r, tuple) else (r, [])
        return conclude(found, component, str(a.path), a.format, notes)
    p.set_defaults(fn=run)
