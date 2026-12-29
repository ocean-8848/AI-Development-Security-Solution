"""Shared types: findings, verdicts and reports."""
from __future__ import annotations

import errno
import os
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from pathlib import Path

UNKNOWN_SOURCE = "来源未知"  # in a list of knowledge versions: something was used, and nobody recorded what


# Not the code of the component itself. A check that skips more adds it to this set.
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Verdict(IntEnum):
    """Ordered by strictness. The value doubles as the CLI exit code."""
    PASS = 0
    REVIEW = 1
    REJECT = 2


@dataclass
class Finding:
    rule: str
    severity: Severity
    title: str
    file: str
    line: int
    evidence: str
    control: str = ""
    engine: str = "rules"

    def to_dict(self) -> dict:
        return {**asdict(self), "severity": self.severity.name}


@dataclass
class Report:
    target: str
    kind: str
    digest: str
    findings: list[Finding] = field(default_factory=list)
    # Reasons why the scan is incomplete. An incomplete scan never passes.
    gaps: list[str] = field(default_factory=list)
    llm: str = "off"
    llm_summary: str = ""
    # Only for the report on a whole repository: the files that were read, and what was left out on purpose
    covered: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> Verdict:
        worst = max((f.severity for f in self.findings), default=0)
        if worst >= Severity.HIGH:
            return Verdict.REJECT
        if worst == Severity.MEDIUM or self.gaps:
            return Verdict.REVIEW
        return Verdict.PASS

    def to_dict(self) -> dict:
        return {
            "target": self.target, "kind": self.kind, "digest": self.digest,
            "verdict": self.verdict.name, "llm": self.llm, "llm_summary": self.llm_summary,
            "gaps": self.gaps, "covered": self.covered, "skipped": self.skipped, "findings": [f.to_dict() for f in self.findings],
        }


def home() -> Path:
    """State directory: lock file, cache, approvals, audit log."""
    p = Path(os.environ.get("ADSS_HOME") or Path.home() / ".adss")
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = p.stat()
    if st.st_mode & 0o077 and st.st_uid == os.getuid():  # state of approvals and keys: no other user may list or read it
        p.chmod(0o700)
    return p


def existing(path: Path) -> Path:
    """A path that somebody asked to check. One that is not there is an error, never a clean result."""
    if not Path(path).exists():
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
    return Path(path)


def printable(text: str, limit: int = 160) -> str:
    """Make untrusted text safe to print: no control, bidi or invisible characters."""
    out = "".join(c if c.isprintable() else f"\\u{{{ord(c):x}}}" for c in text)
    return out if len(out) <= limit else out[: limit - 1] + "…"
