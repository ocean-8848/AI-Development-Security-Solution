"""K26 read the files of a repository that nobody has checked yet: no link is followed, no device is opened, and size, number and time have a limit."""
from __future__ import annotations

import os
import re
import signal
import stat
import threading
from collections import Counter
from contextlib import contextmanager
from fnmatch import fnmatchcase
from pathlib import Path

from inspection_runtime.finding_output import SKIP
from .vulnerabilities.component_versions import LOCKS

MAX_BYTES, MAX_FILES = 2_000_000, 5000
YAML, LOCK = (".yml", ".yaml"), (*LOCKS, "package.json", "pyproject.toml")
# A YAML or JSON file that cannot be parsed matters only when it looks like one of the files below.
LOOKS = re.compile(r"(?m)^(apiVersion|services|model_list|binds|gateways)\s*:|^\s*\"(apiVersion|services|model_list|binds|gateways)\"\s*:")


class Slow(BaseException):
    """Not an Exception, so that no check can swallow it."""


class Other(Exception):
    """Not a deployment file, whatever its name says."""


@contextmanager
def deadline(seconds: float):
    """Stop a file that is made to be slow. Only the main thread of a POSIX system has this timer; elsewhere the size limits remain."""
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "SIGALRM"):
        yield
        return

    def stop(*_):
        raise Slow
    old = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def docker_name(name: str) -> bool:
    return bool(re.fullmatch(r"(?i)(.*\.)?(docker|container)file([._-].*)?", name)) and not name.lower().endswith((".dockerignore", ".md", ".py", ".sh"))


def wanted(name: str, folder: str = "") -> bool:
    return docker_name(name) or name.lower().endswith((*YAML, ".json")) or name in LOCK or bool(re.fullmatch(r".*(requirements|constraints).*\.txt", name)) or name.endswith(".txt") and folder == "requirements"


def walk_files(root: Path, exclude: list[str]) -> tuple[list[Path], list[tuple[str, str]], list[str]]:
    """(files, what was not checked and why, notes)."""
    if root.is_symlink() or not root.exists():
        raise ValueError(f"目标不存在，或者是符号链接：{root}")
    if root.is_file():
        if root.stat().st_size <= MAX_BYTES and not root.read_bytes().strip():
            raise ValueError(f"{root} 是空文件，没有内容可检查。核对路径，或者先生成这个文件")
        return [root], [], []
    out, missed, skipped, left = [], [], Counter(), 0

    def failed(e: OSError) -> None:
        missed.append((os.path.relpath(e.filename, root), "目录不能读取"))
    for cur, dirs, names in os.walk(root, onerror=failed):
        here = Path(cur)
        for d in sorted(dirs):
            if (here / d).is_symlink():
                missed.append(((here / d).relative_to(root).as_posix(), "符号链接指向的目录，没有跟随"))
            elif d in SKIP:
                skipped[d] += 1
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (here / d).is_symlink())
        for n in sorted(names):
            p = here / n
            rel = p.relative_to(root)
            if here.name == "charts" and n.endswith(".tgz"):
                missed.append((rel.as_posix(), "打包的子 Chart，没有解开"))
            elif wanted(n, here.name):
                if any(fnmatchcase(rel.as_posix(), g) for g in exclude):
                    left += 1
                elif p.is_symlink():
                    missed.append((rel.as_posix(), "符号链接，没有跟随"))
                else:
                    out.append(p)
    notes = [f"按 --exclude 跳过 {left} 个文件"] if left else []
    if skipped:
        notes.append("没有进入这些目录：" + "、".join(f"{d}（{n} 个）" for d, n in sorted(skipped.items())))
    if len(out) > MAX_FILES:
        missed.append((".", f"文件太多：只检查了前 {MAX_FILES} 个，另有 {len(out) - MAX_FILES} 个没有检查"))
    return out[:MAX_FILES], missed, notes


def read_text(p: Path) -> str:
    """The text of a regular file. A link, a device or a pipe is refused by the system call itself."""
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode):
            raise ValueError("不是普通文件")
        raw = f.read(MAX_BYTES + 1)
    text = raw.decode("utf-8-sig", "replace")
    problem = f"大于 {MAX_BYTES // 1_000_000} MB" if len(raw) > MAX_BYTES else "不是 UTF-8 文本" if "\0" in text else ""
    if problem and p.suffix.lower() in (*YAML, ".json") and not LOOKS.search(text.replace("\0", "")):
        raise Other
    if problem:
        raise ValueError(problem)
    return text
