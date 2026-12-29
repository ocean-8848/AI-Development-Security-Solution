"""Where the samples, the examples and the source of the tools are. A test that runs against installed packages gets the folder from TOOLS_FOLDER."""
import os
from collections.abc import Iterator
from pathlib import Path

TOOLS = Path(os.environ.get("TOOLS_FOLDER") or Path(__file__).resolve().parents[4])


def source_folders() -> list[Path]:
    """The package folders of all tools and shared parts, without the support for tests."""
    return sorted(p for d in ("frameworks", "packages") for p in (TOOLS / d).glob("*/src/*") if p.is_dir() and p.name not in ("tool_testing", "__pycache__"))


def source_files(pattern: str = "*.py") -> Iterator[tuple[str, Path]]:
    """(path from the folder of the source, such as tool_gateway/call_gateway.py; the file)."""
    for folder in source_folders():
        for f in sorted(folder.rglob(pattern)):
            if f.is_file() and f.suffix != ".pyc":
                yield f.relative_to(folder.parent).as_posix(), f
