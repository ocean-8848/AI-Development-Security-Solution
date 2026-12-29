"""One fingerprint for a whole directory. The component scan and the collector on a computer use the same one, so that their results can be compared.

Standard library only: the collector carries this file with it."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path


EXCLUDED = ".git"  # it changes with every fetch, so a fingerprint with it would fit nothing. What can run from it: git_programs
# Settings of git that start a program, or that take more settings from another file
_RUNS = re.compile(r"(core\.(hookspath|fsmonitor|sshcommand|gitproxy|askpass|editor|pager|alternaterefscommand)|include(if)?\.(.*\.)?path|filter\..*\.(clean|smudge|process)|(diff|difftool|merge|mergetool)\..*\.(command|textconv|cmd|driver)|"
                   r"diff\.external|credential\.(.*\.)?helper|gpg\.(.*\.)?program|gpg\.ssh\.defaultkeycommand|sequence\.editor|interactive\.difffilter|pager\..*|remote\..*\.(uploadpack|receivepack|vcs)|uploadpack\.packobjectshook|trailer\..*\.(command|cmd)|browser\..*\.cmd|man\..*\.cmd)")


def _settings(text: str) -> list[str]:
    """The names of the settings of a git configuration, in lower case, as `section.sub.key`. `!` at the end: the value starts with it, so an alias is a command."""
    out, section = [], ""
    for line in text.splitlines():
        if m := re.match(r"\s*\[\s*([\w.-]+)(?:\s+\"((?:[^\"\\]|\\.)*)\")?\s*\]", line):
            section, line = ".".join(filter(None, m.groups())), line[m.end():]
        if m := re.match(r"\s*([A-Za-z][\w-]*)\s*(?:=\s*\"?\s*(!)?|$|[#;])", line):
            out.append(f"{section}.{m[1]}".lower() + (m[2] or ""))
    return out


def git_programs(root: Path) -> list[tuple[Path, str]]:
    """What git would run that is in a `.git` below this directory and so not in the fingerprint: (file, "hook" | the setting | "elsewhere" | "unreadable").
    The examples that git puts there (`*.sample`) do not run."""
    out = []
    for cur, dirs, names in os.walk(root, followlinks=False):
        here = Path(cur)
        if EXCLUDED in names:  # a file with the path of the real directory: a worktree or a submodule
            out.append((here / EXCLUDED, "elsewhere"))
        if EXCLUDED not in dirs:
            continue
        dirs.remove(EXCLUDED)
        git = here / EXCLUDED
        if git.is_symlink():
            out.append((git, "elsewhere"))
            continue
        for at, below, files in os.walk(git, followlinks=False):
            below[:] = [d for d in below if not (Path(at) == git and d in ("objects", "refs", "logs"))]
            if Path(at).name == "hooks":
                out += [(Path(at) / n, "hook") for n in files if not n.endswith(".sample")]
            out += [(Path(at) / d, "elsewhere") for d in below if (Path(at) / d).is_symlink()]
            for n in files:
                if n in ("config", "config.worktree"):
                    try:
                        text = (Path(at) / n).read_text("utf-8", "replace") if (Path(at) / n).stat().st_size < 1_000_000 else None
                    except OSError:
                        text = None
                    out += [(Path(at) / n, "unreadable")] if text is None else [(Path(at) / n, x.rstrip("!")) for x in _settings(text) if _RUNS.fullmatch(x.rstrip("!")) or x.startswith("alias.") and x.endswith("!")]
    return sorted(set(out))


def tree_digest(root: Path, max_files: int | None = None, max_bytes: int | None = None, without: frozenset[str] = frozenset()) -> str:
    """Hash of every file, including those a scan skips, except .git (see git_programs). A link counts with its target, not with what is behind it.
    A link, a pipe and a device are marked as what they are: a file whose text is the target of the link is another thing. The fingerprint of a directory with files only is the same as before there was a mark.
    With a limit, a larger directory raises ValueError: a part of it would have a fingerprint that fits nothing.
    `without`: names to leave out wherever they are. A `.git` that is a file or a link counts otherwise. It has a path of this computer in it, so with it the same content has another fingerprint on each computer."""
    if root.is_file():
        return hashlib.sha256(root.read_bytes()).hexdigest()
    h, count, size = hashlib.sha256(), 0, 0
    for cur, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != EXCLUDED and d not in without)
        for n in sorted(names + [d for d in dirs if (Path(cur) / d).is_symlink()]):
            if n in without:
                continue
            p = Path(cur) / n
            count += 1
            size += p.lstat().st_size
            if (max_files is not None and count > max_files) or (max_bytes is not None and size > max_bytes):
                raise ValueError("too-large")
            # A pipe or a device is not read: that could wait forever
            body = os.readlink(p).encode("utf-8", "surrogateescape") if p.is_symlink() else p.read_bytes() if p.is_file() else b"not a regular file"
            mark = ["link"] if p.is_symlink() else [] if p.is_file() else ["other"]
            item = json.dumps([str(p.relative_to(root)), hashlib.sha256(body).hexdigest(), *mark], ensure_ascii=False, separators=(",", ":"))
            h.update(item.encode("utf-8", "surrogatepass"))
    return h.hexdigest()
