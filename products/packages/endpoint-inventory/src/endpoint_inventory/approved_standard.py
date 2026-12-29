"""K02 Is the coding standard on a computer the one that the company approved? The computer sends fingerprints of what is there, and only this service compares.

A file that says its own version proves nothing: whoever changes the text can leave the version as it is."""
from __future__ import annotations

import time
from pathlib import Path

from human_approval import reviewers
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit, rows, sha
from .endpoint_collector import RULES_FILE, standard_digest, standard_field

SCHEMA = """CREATE TABLE IF NOT EXISTS approved_standards(hook TEXT PRIMARY KEY, claude TEXT, codex TEXT, version TEXT, owner TEXT, by TEXT, at REAL);"""
FILES = {"hook": RULES_FILE, "claude": "claude/CLAUDE.md", "codex": "codex/AGENTS.md"}  # as `development-review coding-standard compile …` writes them


def approve(folder: Path, by: str | None) -> dict:
    """Take the files that MDM delivers as the approved ones. The set from before stays known, so an old one is told apart from a changed one."""
    reviewers.require(by, "登记批准的编码规范", "admin")
    text = {}
    for client, name in FILES.items():
        if not (folder / name).is_file():
            raise ValueError(f"{folder} 中没有 {name}。先运行 development-review coding-standard compile --out {folder}")
        text[client] = (folder / name).read_text("utf-8")
    d = {k: standard_digest(k, x) for k, x in text.items()}
    if not all(d.values()):
        raise ValueError(f"{folder} 中的 {FILES[next(k for k in d if not d[k])]} 没有规范的内容")
    version, owner = (printable(standard_field(text["hook"], k), 100) for k in ("version", "owner"))
    with db(SCHEMA) as c:
        c.execute("INSERT OR REPLACE INTO approved_standards VALUES(?,?,?,?,?,?,?)", (d["hook"], d["claude"], d["codex"], version, owner, by, time.time()))
        emit("standard_approved", "shadow", user=by, version=version, digest=d["hook"])
    return {"version": version, "owner": owner, "sha256": d["hook"]}


def approved() -> list[dict]:
    """The newest first: that is the one that a computer should have."""
    with db(SCHEMA) as c:
        return rows(c.execute("SELECT * FROM approved_standards ORDER BY at DESC"))


def state(place: dict, known: list[dict]) -> str:
    """current, outdated (approved before), changed (never approved), unverified (nobody approved one here), or what the computer says: missing, overridden, unreadable."""
    if place["state"] in ("missing", "overridden", "unreadable"):
        return place["state"]
    if not known:
        return "unverified"
    at = next((i for i, x in enumerate(known) if x[place["client"]] == place["digest"]), None)
    return "changed" if at is None else "current" if at == 0 else "outdated"
