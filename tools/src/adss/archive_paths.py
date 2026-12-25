"""Names inside an archive: none may leave the folder that it is unpacked to."""
from __future__ import annotations

from pathlib import PurePosixPath


def stays_inside(name: str) -> bool:
    p = PurePosixPath(name)
    return not p.is_absolute() and ".." not in p.parts
