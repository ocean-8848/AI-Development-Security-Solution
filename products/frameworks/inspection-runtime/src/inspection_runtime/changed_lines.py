"""The lines of a change: read a unified diff, tell the code of a line from its strings and comments, tell a test file from other code."""
from __future__ import annotations

import re

TEST = re.compile(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]+\.py$|[._](test|spec)\.[jt]sx?$|_test\.(go|py)$|Test\.java$")
_STRING = re.compile(r"""'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\\n]|\\.)*`""")
_HASH_COMMENT = (".py", ".rb", ".sh", ".yml", ".yaml", ".toml", ".pl", ".r")


def code_part(path: str, line: str) -> str:
    """The line without string literals and comments, so a commented-out or quoted assert does not count."""
    code = _STRING.sub('""', line)
    if path.lower().endswith(_HASH_COMMENT):
        return code.split("#", 1)[0]
    return re.split(r"//|/\*|^\s*\*|<!--", code, maxsplit=1)[0]


def parse_diff(text: str) -> dict[str, dict]:
    """{path: {added: [(line, text)], removed: [text], status}} from a unified diff."""
    out, cur, n = {}, None, 0
    for line in text.splitlines():
        if line.startswith("diff --git "):
            cur, n = {"added": [], "removed": [], "status": "M"}, 0
            out[line.rpartition(" b/")[2]] = cur
        elif cur is None:
            continue
        elif n == 0 and line.startswith(("new file", "deleted file")):
            cur["status"] = "A" if line[0] == "n" else "D"
        elif m := re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", line):
            n = int(m[1]) or 1
        elif n and line.startswith("+"):
            cur["added"].append((n, line[1:]))
            n += 1
        elif n and line.startswith("-"):
            cur["removed"].append(line[1:])
    return out
