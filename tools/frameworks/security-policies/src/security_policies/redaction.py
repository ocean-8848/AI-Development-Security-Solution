"""K08 redaction: the patterns of secrets and personal data, and their removal from a text or a JSON value."""
from __future__ import annotations

import re

# (name, data level, pattern). Level follows handbook chapter 01, section 4.2: L4 restricted, L3 confidential.
SECRETS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}")),
    # The keys of a gateway are shorter. A digit and a capital, or no dash at all, keep names such as sk-loading-indicator-wrapper out
    ("openai_key", re.compile(r"\bsk-(?!ant-)(?=[A-Za-z0-9_-]{0,31}\d)(?:(?=[A-Za-z0-9_-]{0,31}[A-Z])[A-Za-z0-9_-]{20,31}|[a-z0-9]{20,31})(?![A-Za-z0-9_-])")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("bedrock_key", re.compile(r"\bABSK[A-Za-z0-9+/]{60,}={0,2}")),
    ("zhipu_key", re.compile(r"\b[0-9a-f]{32}\.[A-Za-z0-9]{16}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("aliyun_key", re.compile(r"\bLTAI[A-Za-z0-9]{12,24}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("assigned_secret", re.compile(
        r"(?i)(?<![A-Za-z])(?:password|passwd|secret|api[_-]?key|access[_-]?token|密码|口令)[\"']?\s*[:=：]\s*[\"']?"
        r"(?P<v>(?!\$|<|\{|your|xxx|\*\*\*|example|changeme|os\.|process\.|env)[^\s\"',;]{8,})")),
]


def _cn_id(s: str) -> bool:
    w = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    return "10X98765432"[sum(int(a) * b for a, b in zip(s[:17], w)) % 11] == s[17].upper()


def _luhn(s: str) -> bool:
    d = [int(c) for c in re.sub(r"\D", "", s)][::-1]
    return len(set(d)) > 1 and sum(sum(divmod(x * 2, 10)) if i % 2 else x for i, x in enumerate(d)) % 10 == 0


PII = [
    ("cn_id_card", "L4", re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![\dA-Za-z])"), _cn_id),
    ("bank_card", "L4", re.compile(r"(?<![\d.])(?:\d{4}[ -]?){3}\d{4}(?:\d{3})?(?![\d.])"), _luhn),
    ("cn_mobile", "L3", re.compile(r"(?<!\d)(?:\+?86[ -]?)?1[3-9]\d[ -]?\d{4}[ -]?\d{4}(?!\d)"), None),
    ("email", "L3", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"), None),
]


def redact_sensitive(text: str, min_level: str = "L3") -> tuple[str, list[dict]]:
    """min_level L3 also removes e-mail addresses and phone numbers; L4 keeps them."""
    hits: list[dict] = []

    def sub(name: str, level: str, kind: str, check=None):
        def repl(m: re.Match) -> str:
            value = m.groupdict().get("v") or m.group(0)
            if value.startswith("[已脱敏:") or (check and not check(value)):
                return m.group(0)
            hits.append({"type": kind, "name": name, "level": level})
            return m.group(0).replace(value, f"[已脱敏:{name}]")
        return repl

    for name, pattern in SECRETS:
        text = pattern.sub(sub(name, "L4", "secret"), text)
    for name, level, pattern, check in PII:
        if level >= min_level:
            text = pattern.sub(sub(name, level, "pii", check), text)
    return text, hits


_SECRET_KEY = re.compile(r"password|passwd|secret|token|api[_-]?key|authorization|credential|密码|口令", re.I)


def redact_object(x, min_level: str = "L3"):
    """Redact every string in a JSON value. A field whose name says it is a secret is removed whole."""
    if isinstance(x, str):
        return redact_sensitive(x, min_level)[0]
    if isinstance(x, list):
        return [redact_object(v, min_level) for v in x]
    if isinstance(x, dict):
        return {str(k): "[已脱敏:field]" if _SECRET_KEY.search(str(k)) and isinstance(v, (str, int, float)) and v
                else redact_object(v, min_level) for k, v in x.items()}
    return x
