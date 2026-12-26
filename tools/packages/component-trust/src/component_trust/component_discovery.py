"""K03 which files of a repository a client loads: components in its folders, behind links and in plugins, and what an instruction file imports."""
from __future__ import annotations

import os
import re
from pathlib import Path

from inspection_runtime.data_types import SKIP_DIRS, Finding, Report, Severity, printable
from inspection_runtime.state_store import canonical, sha
from security_policies import instruction_files
from .client_config import parse_config
from .source_readings import CODE_EXT, DOC_EXT, text_of

MAX_FILE = 1_000_000
COVERAGE = "instruction-files"
_AGENT_DIRS = (".claude", ".codex", ".agents", ".cursor", ".gemini")
_CONFIG_EXT = {".md", ".mdc", ".json", ".toml"} | CODE_EXT


def discover(root: Path, skipped: list[str] | None = None) -> list[tuple[Path, str]]:
    """Find every agent component in a repository. Paths count from `root`: the directories above it say nothing about it."""
    out: list[tuple[Path, str]] = []
    top = f"{root.resolve().name}/" if root.resolve().name in _AGENT_DIRS else ""  # somebody scans the folder of a client itself
    seen: set[Path] = set()
    for cur, dirs, files in os.walk(root):
        here = Path(cur)
        for manifest in (here / d / "plugin.json" for d in (".claude-plugin", ".codex-plugin")):
            if manifest.is_file():
                out += [(p, "plugin") for p in _plugin_parts(here, manifest)]
        place = top + here.relative_to(root).as_posix()
        in_agent_dir = any(p in _AGENT_DIRS for p in place.split("/"))
        if in_agent_dir:
            out += _behind_links(here, sorted(dirs), root, seen)
        # Names such as samples are only left out where a client loads nothing
        left = sorted(d for d in dirs if d in SKIP_DIRS or d == "samples" and not in_agent_dir)
        dirs[:] = sorted(d for d in dirs if d not in left)
        if skipped is not None:
            skipped += [(here / d).relative_to(root).as_posix() for d in left]
        if is_skill(here):
            out.append((here, "skill"))
            dirs.clear()
            continue
        out += [(here / n, kind) for n in sorted(files) if (kind := _component_kind(top + (here / n).relative_to(root).as_posix()))]
    return list(dict(reversed(out)).items())[::-1]  # one entry for each path; the first kind stays


def _component_kind(rel: str) -> str | None:
    """How the scan reads this file, or None when no client loads it. macOS and Windows ignore case, so this does too."""
    p = Path(rel.lower())
    if p.name == ".mcp.json" or p.name == "mcp.json" and p.parent.name in (".vscode", ".cursor") or p.name == "config.toml" and p.parent.name == ".codex":
        return "mcp-config"
    kind = instruction_files.kind_of(rel)
    if kind == "rule" or kind == "config" and (p.suffix in _CONFIG_EXT or not p.suffix and not p.name.startswith(".")):
        return "rule"
    return "readme" if kind == "context" else None


def _behind_links(here: Path, dirs: list[str], root: Path, seen: set[Path]) -> list[tuple[Path, str]]:
    """Skills behind links in a folder of a client. os.walk does not enter links, but the client does."""
    out: list[tuple[Path, str]] = []
    for link in (here / d for d in dirs):
        if not link.is_symlink() or not link.is_dir() or link.resolve() in seen:
            continue
        seen.add(link.resolve())
        if is_skill(link):
            out.append((link, "skill"))
        elif not link.resolve().is_relative_to(root.resolve()) or SKIP_DIRS & set(link.resolve().parts):
            out += [(link / p.relative_to(link.resolve()), k) for p, k in _below(link.resolve())]
    return out


def _plugin_parts(d: Path, manifest: Path) -> list[Path]:
    """What a client loads from a plugin besides its skills: the default places and those the manifest names."""
    names = ["hooks", "commands", "agents", ".mcp.json"]
    try:
        doc = parse_config(manifest.read_text("utf-8", "replace"), ".json")
        for v in (doc.get(k) for k in ("hooks", "commands", "agents", "skills", "mcpServers")) if isinstance(doc, dict) else ():
            names += [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)]
    except ValueError:
        pass  # scan_path reports it
    out, top = [manifest], d.resolve()
    for n in names:
        p = d / n.removeprefix("./")
        if p.resolve().is_relative_to(top) and p.resolve() != top and p.exists():
            out += [p] if p.is_file() else [x for x in sorted(p.rglob("*")) if x.is_file() and x.suffix.lower() in {".md", ".json"} | CODE_EXT | {""}]
    return list(dict.fromkeys(out))


def is_skill(d: Path) -> bool:
    return (d / "SKILL.md").exists() or any(n.lower() == "skill.md" for n in os.listdir(d))


def _below(d: Path) -> list[tuple[Path, str]]:
    return [(Path(cur), "skill") for cur, _, names in os.walk(d) if any(n.lower() == "skill.md" for n in names)][:200]


def coverage(root: Path, targets: list[tuple[Path, str]], skipped: list[str], none_expected: bool = False) -> Report:
    """What the scan of a repository read. Nothing found is not the same as nothing wrong (DEV-05)."""
    files = sorted(p.relative_to(root).as_posix() for p, kind in targets if kind != "skill")
    r = Report(str(root), COVERAGE, sha(canonical(files)), covered=files, skipped=sorted(skipped))
    if not targets and not none_expected:
        r.findings.append(Finding("I001", Severity.MEDIUM, "没有发现指令文件，不能说明检查已完成", ".", 1,
                                  "核对扫描的目录和识别清单。确认仓库没有指令文件时，加 --no-instruction-files", "DEV-05"))
    return r


_CODE_SPAN = re.compile(r"^(```|~~~)[\s\S]*?^\1|`[^`\n]*`", re.M)


def imported_files(path: Path, report: Report) -> dict[str, Path]:
    """Files that a memory file loads with @path (Claude Code: relative to the file, at most 5 levels, not in code)."""
    root = next((d for d in path.resolve().parents if (d / ".git").exists()), path.resolve().parent)
    out: dict[str, Path] = {}
    level, seen, names = [path], {path.resolve()}, {path: path.name}
    for _ in range(5):
        nxt = []
        for f in level:
            text = _CODE_SPAN.sub(" ", text_of(f.read_bytes()[:MAX_FILE])[0])
            for m in re.finditer(r"(?:^|(?<=\s))@((?:\\ |[^\s`\"'<>])+)", text):
                name = m[1].replace("\\ ", " ")
                for name in dict.fromkeys((name, name.rstrip(".,;:!?)，。；：）"))):
                    try:
                        p = (f.parent / Path(name).expanduser()).resolve()
                        ok = p.is_file()
                    except (OSError, ValueError, RuntimeError):
                        ok = False
                    if ok and p not in seen:
                        seen.add(p)
                        rel = str(p.relative_to(root)) if p.is_relative_to(root) else str(p)
                        if rel == path.name:  # sub/CLAUDE.md that imports ../CLAUDE.md: with one name for both, one of them would not be read
                            rel = f"./{rel}"
                        if not p.is_relative_to(root) and p.suffix.lower() not in DOC_EXT:  # @~/.ssh/id_rsa: do not read it
                            report.findings.append(Finding("F006", Severity.HIGH, "规则文件导入仓库之外的文件", names[f], 1, printable(m[0]), "DEV-09"))
                        elif len(out) >= 50:
                            report.gaps.append("导入的文件过多，只扫描了前 50 个")
                            return out
                        else:
                            out[rel], names[p] = p, rel
                            nxt.append(p)
                        break
        level = nxt
    return out
