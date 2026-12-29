"""K20 who should repair a finding: the owner of the file in CODEOWNERS, then the author of the merge request, then the technical owner of the registered asset."""
from __future__ import annotations

import re
from pathlib import Path

from inspection_runtime import code_owners
from inspection_runtime.tool_links import MissingTool
from .other_tools import assets
from .repository_history import run_git


def _code_owners(repo: Path, base: str) -> str:
    """From the target branch: the change itself must not choose who looks at it."""
    for name in code_owners.PLACES:
        try:
            return run_git(repo, "show", f"{base}:{name}")
        except ValueError:
            continue
    return ""


def _asset(project: str) -> str:
    try:
        return str((assets().get(project)["card"].get("owners") or {}).get("technical") or "")
    except (MissingTool, RuntimeError, ValueError, KeyError):  # not installed, not registered
        return ""


def assign(repo: Path, base: str, project: str, author: str, found: list[dict]) -> None:
    """Adds `owner` and `owner_from` to each finding. Empty when nobody is known."""
    text = _code_owners(repo, base)
    author = author if re.fullmatch(r"[\w][\w.-]{0,254}", author) else ""
    asset = _asset(project) if project and found and not author else ""
    for x in found:
        who = " ".join(code_owners.owners(text, x["file"]))
        x["owner"], x["owner_from"] = (who, "code_owners") if who else (f"@{author}", "author") if author else (asset, "asset") if asset else ("", "")
