"""K11 secrets in a text: known formats and values with high entropy. Used by every check that reads code or configuration."""
from __future__ import annotations

import bisect
import math
import re
from collections import Counter

from inspection_runtime.data_types import Finding, Severity
from inspection_runtime.state_store import sha
from .redaction import SECRETS

_ASSIGN = re.compile(r"(?i)(?:secret|token|key|passw(?:or)?d|credential|auth)[\w.-]{0,20}[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/_=.-]{20,120})[\"']")
_PLACEHOLDER = re.compile(r"(?i)example|placeholder|dummy|changeme|your[_-]|xxxx|\.\.\.|<|\$\{|vault://|kms://|0000000")
IGNORE = re.compile(r"adss:allow-secret")
_CODE = re.compile(r"(?:import\.meta|self|this|config|settings|cfg|req|request)\.\w|[A-Za-z_][\w.]*\(|[A-Za-z_]\w*[)\]}]+$")  # an expression, not a value


def entropy(s: str) -> float:
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values()) if s else 0.0


def scan_lines(text: str, file: str) -> list[tuple[Finding, str]]:
    """Findings with a fingerprint. Evidence never holds the secret."""
    out, seen = [], set()
    starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def add(rule: str, value: str, pos: int, sev: Severity) -> None:
        n = bisect.bisect_right(starts, pos)
        line = text[starts[n - 1]:text.find("\n", pos) if text.find("\n", pos) >= 0 else None]
        if (value, n) in seen or IGNORE.search(line) or _PLACEHOLDER.search(value) or (rule == "assigned_secret" and _CODE.match(value)):
            return
        seen.add((value, n))
        out.append((Finding(f"SEC-{rule}", sev, "疑似密钥", file, n, f"{value[:4]}…（{len(value)} 个字符）", "IAM-11"), sha(f"{rule}:{value}")[:20]))

    for name, pattern in SECRETS:
        for m in pattern.finditer(text):
            add(name, m.groupdict().get("v") or m.group(0), m.start(), Severity.MEDIUM if name == "assigned_secret" else Severity.HIGH)
    for m in _ASSIGN.finditer(text):
        if entropy(m[1]) >= 4.0 and re.search(r"\d", m[1]):
            add("high_entropy", m[1], m.start(1), Severity.MEDIUM)
    return out
