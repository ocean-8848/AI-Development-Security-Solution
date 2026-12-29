"""Who answers for a file: the CODEOWNERS file of a repository, read by the rules of GitLab (https://docs.gitlab.com/user/project/codeowners/reference/, 2026-12)."""
from __future__ import annotations

import re
from pathlib import Path

PLACES = ("CODEOWNERS", "docs/CODEOWNERS", ".gitlab/CODEOWNERS")  # the first one that is there counts
SECTION = re.compile(r"\^?\[([^\]]+)\](?:\[\d+\])?\s*(.*)$")
OWNER = re.compile(r"@{1,2}[\w.-]+(?:/[\w.-]+)*|[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _pattern(text: str) -> re.Pattern:
    """Without a leading slash a path counts in every folder. A path that ends with a slash means everything below it."""
    path = text.replace("\\ ", " ").replace("\\#", "#")
    path = path[1:] if path.startswith("/") else path if path == "*" else f"**/{path}"
    if path.endswith("/"):
        path += "**/*"
    out = "".join({"**/": "(?:[^/]+/)*", "**": ".*" if path == "**" else "[^/]*", "*": "[^/]*", "?": "[^/]"}.get(p, re.escape(p)) for p in re.split(r"(\*\*/|\*\*|\*|\?)", path))
    return re.compile(".*" if path == "*" else out)


def owners(text: str, file: str) -> list[str]:
    """In each section the last line that matches counts, and `!` takes a file out of its section. The owners of all sections together, without repeats."""
    sections, name = {"": ([], [])}, ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if m := SECTION.match(line):
            name = m[1].strip().lower()
            sections.setdefault(name, ([], []))[0].extend(OWNER.findall(m[2]))
            continue
        parts = re.split(r"(?<!\\)\s+", line, maxsplit=1)
        sections[name][1].append((parts[0], OWNER.findall(parts[1]) if len(parts) > 1 else []))
    out = []
    for default, rules in sections.values():
        if any(p.startswith("!") and _pattern(p[1:]).fullmatch(file) for p, _ in rules):
            continue
        for p, who in reversed(rules):
            if not p.startswith("!") and _pattern(p).fullmatch(file):
                out += who or default
                break
    return list(dict.fromkeys(out))


def repository(path: Path) -> Path | None:
    """The root of the repository that holds this file or folder."""
    here = path.resolve()
    return next((top for top in [here, *here.parents] if (top / ".git").exists()), None)


def text_of(top: Path) -> str:
    """The CODEOWNERS of a repository on disk, or nothing."""
    found = next((top / n for n in PLACES if (top / n).is_file() and not (top / n).is_symlink()), None)
    return found.read_text("utf-8", "replace") if found else ""
