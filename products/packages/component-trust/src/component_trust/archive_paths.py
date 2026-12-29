"""Names inside an archive: none may leave the folder that it is unpacked to, and none may mean something to a program that only comes near the files."""
from __future__ import annotations

import re
from pathlib import PurePosixPath

# A name outside this set can become another name on the way: Unicode has invisible letters that macOS drops, `git~1` is `.git` on Windows, and accents have two spellings. Chinese characters have one.
_PLAIN = re.compile(r"[A-Za-z0-9_@\u4e00-\u9fff]([A-Za-z0-9_@\u4e00-\u9fff .+,=()-]*[A-Za-z0-9_@\u4e00-\u9fff+=()-])?")
_DEVICE = re.compile(r"(con|prn|aux|nul|com\d|lpt\d) *(\..*)?", re.I)  # Windows cannot write such a file, and then nobody there gets the rest either
MAX_PATH = 180
_DOTTED = {".claude-plugin", ".mcp.json", ".lsp.json"}
# What Claude Code looks for in a plugin. A computer that ignores letter case finds `Hooks/hooks.json` too, and another one does not
_CLIENT = {n.lower(): n for n in ("SKILL.md", "plugin.json", "hooks", "hooks.json", "commands", "agents", "skills", "monitors", "monitors.json", "output-styles", "themes", "workflows", "bin", *_DOTTED)}


def stays_inside(name: str) -> bool:
    p = PurePosixPath(name)
    return not p.is_absolute() and ".." not in p.parts


def refused(names) -> str:
    """Why these files would not arrive everywhere as they are, or would steer another program; "" when they are fine. This says what is allowed, so a new file that Git or an editor obeys needs no new line here."""
    spelled: dict[str, str] = {}
    for name in names:
        parts = PurePosixPath(name).parts
        if len(name) > MAX_PATH:
            return f"{name}：路径超过 {MAX_PATH} 个字符，有些电脑写不出这个文件"
        for i, part in enumerate(parts, 1):
            if (right := _CLIENT.get(part.lower(), part)) != part:
                return f"{name}：大小写不对，要写成 {right}"
            if part.startswith(".") and part not in _DOTTED:
                return f"{name}：以点开头的名称只能是 {'、'.join(sorted(_DOTTED))}。Git 和其他工具会按这类文件运行命令或改变内容，先从提交的目录中删除"
            if part not in _DOTTED and not _PLAIN.fullmatch(part):
                return f"{name}：名称只能用英文字母、数字、汉字、空格和 _ @ . + , = ( ) -，不能以空格或点结尾"
            if _DEVICE.fullmatch(part) or part.lower() == "head":  # a folder with HEAD, objects and refs is a Git repository without the name .git, and has settings that run commands
                return f"{name}：{part} 是 Windows 或 Git 的保留名称"
            path = "/".join(parts[:i])
            if spelled.setdefault(path.lower(), path) != path:
                return f"{name} 与 {spelled[path.lower()]} 只有大小写不同，在有些电脑上是同一个文件"
    return ""
