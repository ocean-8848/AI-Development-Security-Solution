"""Files in the state directory. Rows go through state_store.db(), files through this module, and nothing else of the product writes there:
tests/architecture/write_functions.py looks at every way to open a file or a database, and finds the callers of write(), update() and move_in().

A file is readable by the owner only and is replaced as a whole, so nobody reads half of it."""
from __future__ import annotations

import os
import secrets
import shutil
from collections.abc import Callable
from pathlib import Path

from .data_types import home


def path(*parts: str) -> Path:
    """Where the file is, to read it. The parts are names, not paths: a name with `..` or a slash would lead out of the directory."""
    if bad := [p for p in parts if p in ("", ".", "..") or "/" in p or "\\" in p or "\0" in p]:
        raise ValueError(f"不是状态目录中的文件名：{bad[0]!r}")
    return home().joinpath(*parts)


def _made(parts) -> Path:
    p = path(*parts)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    return p


def write(data: str | bytes, *parts: str) -> None:
    p = _made(parts)
    new = p.with_name(f".{p.name}.{secrets.token_hex(4)}")
    try:
        with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(data.encode("utf-8") if isinstance(data, str) else data)
        os.replace(new, p)
    finally:
        new.unlink(missing_ok=True)


def update(change: Callable[[str], str], *parts: str) -> None:
    """Read, change and replace a file under a lock, so two processes at once both keep their part. `change` gets "" when there is no file."""
    import fcntl
    p = _made(parts)
    with os.fdopen(os.open(p.with_name(f"{p.name}.lock"), os.O_RDWR | os.O_CREAT, 0o600), "r+") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        write(change(p.read_text("utf-8") if p.exists() else ""), *parts)


def move_in(source: Path, *parts: str) -> None:
    """Take a file or a folder from its place outside into the state directory."""
    shutil.move(source, _made(parts))
