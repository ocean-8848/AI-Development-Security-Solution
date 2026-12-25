"""One fingerprint for a whole directory. The component scan and the collector on a computer use the same one, so that their results can be compared.

Standard library only: the collector carries this file with it."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path


def tree_digest(root: Path, max_files: int | None = None, max_bytes: int | None = None) -> str:
    """Hash of every file, including those a scan skips, except .git. A link counts with its target, not with what is behind it.
    With a limit, a larger directory raises ValueError: a part of it would have a fingerprint that fits nothing."""
    if root.is_file():
        return hashlib.sha256(root.read_bytes()).hexdigest()
    h, count, size = hashlib.sha256(), 0, 0
    for cur, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for n in sorted(names + [d for d in dirs if (Path(cur) / d).is_symlink()]):
            p = Path(cur) / n
            count += 1
            size += p.lstat().st_size
            if (max_files is not None and count > max_files) or (max_bytes is not None and size > max_bytes):
                raise ValueError("too-large")
            # A pipe or a device is not read: that could wait forever
            body = os.readlink(p).encode("utf-8", "surrogateescape") if p.is_symlink() else p.read_bytes() if p.is_file() else b"not a regular file"
            item = json.dumps([str(p.relative_to(root)), hashlib.sha256(body).hexdigest()], ensure_ascii=False, separators=(",", ":"))
            h.update(item.encode("utf-8", "surrogatepass"))
    return h.hexdigest()
