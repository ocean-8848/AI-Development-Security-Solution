"""K08 redaction: the patterns of secrets and personal data, and their removal from a text or a JSON value."""
from __future__ import annotations

import base64
import html
import re
from urllib.parse import unquote

# (name, data level, pattern). Level follows handbook chapter 01, section 4.2: L4 restricted, L3 confidential.
SECRETS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.A)),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}", re.A)),
    ("openai_key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}", re.A)),
    # The keys of a gateway are shorter. A digit and a capital, or no dash at all, keep names such as sk-loading-indicator-wrapper out
    ("openai_key", re.compile(r"\bsk-(?!ant-)(?=[A-Za-z0-9_-]{0,31}\d)(?:(?=[A-Za-z0-9_-]{0,31}[A-Z])[A-Za-z0-9_-]{20,31}|[a-z0-9]{20,31})(?![A-Za-z0-9_-])", re.A)),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])", re.A)),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b", re.A)),
    ("bedrock_key", re.compile(r"\bABSK[A-Za-z0-9+/]{60,}={0,2}", re.A)),
    ("zhipu_key", re.compile(r"\b[0-9a-f]{32}\.[A-Za-z0-9]{16}\b", re.A)),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", re.A)),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})", re.A)),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}", re.A)),
    ("aliyun_key", re.compile(r"\bLTAI[A-Za-z0-9]{12,24}\b", re.A)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", re.A)),
    ("auth_header", re.compile(
        r"""(?i)\bauthorization\\{0,3}["']?\s*[:=]\s*\\{0,3}["']?(?:bearer|basic|token)\s+(?P<v>(?!your|xxx|example)[A-Za-z0-9._~+/=-]{12,})""", re.A)),
    ("url_password", re.compile(r"""(?i)(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{1,20}://[^\s/:@"'<>]{0,100}:(?P<v>(?!\$|<|\{|\*|x{3}|pass(?:word)?@)[^\s/@"'<>]{3,200})@""", re.A)),
    # The value ends at the quote that opened it, or without quotes at a space, comma or semicolon. A value that is a reference ($NAME, <name>, env...) is no secret.
    ("assigned_secret", re.compile(
        r"""(?i)(?:password|passwd|passphrase|secret|(?:secret|private|access|secret[_-]?access|api)[_-]?key|(?:access|auth|refresh|session|bearer)[_-]?token|密码|口令)"""
        r"""\\{0,3}["']?\s*[:=：]\s*\\{0,3}(?P<o>["'])?"""
        r"""(?P<v>(?!\$\{?\w+\}?(?:[\s"',;)}\\]|\Z)|\$[({]|<|\{|your|xxx|\*\*\*|example|changeme|os\.|process\.|env(?:\W|iron))(?(o)(?:(?!\\{0,3}(?P=o))\S){8,}|[^\s"',;]{8,}))""", re.A)),
]


def _cn_id(s: str) -> bool:
    s = re.sub(r"[ -]", "", s)
    w = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    return "10X98765432"[sum(int(a) * b for a, b in zip(s[:17], w)) % 11] == s[17].upper()


def _luhn(s: str) -> bool:
    d = [int(c) for c in re.sub(r"\D", "", s)][::-1]
    return len(set(d)) > 1 and sum(sum(divmod(x * 2, 10)) if i % 2 else x for i, x in enumerate(d)) % 10 == 0


PII = [
    ("cn_id_card", "L4", re.compile(r"(?<!\d)[1-9]\d{5}[ -]?(?:19|20)\d{2}[ -]?(?:0[1-9]|1[0-2])[ -]?(?:0[1-9]|[12]\d|3[01])[ -]?\d{3}[\dXx](?![\dA-Za-z])"), _cn_id),
    ("bank_card", "L4", re.compile(r"(?<![\d.])(?:\d{4}[ -]){4}\d{3}(?![\d.])"), _luhn),  # 19 digits as they are printed on the card
    ("bank_card", "L4", re.compile(r"(?<![\d.])(?:\d{4}[ -]?){3}\d{4}(?:\d{3})?(?![\d.])"), _luhn),
    ("bank_card", "L4", re.compile(r"(?<![\d.])3[47]\d{2}[ -]?\d{6}[ -]?\d{5}(?![\d.])"), _luhn),
    # A number between two hexadecimal letters is a piece of a hash.
    ("cn_mobile", "L3", re.compile(r"(?<!\d)(?!(?<=[a-f])\d{11}[a-f])(?:\+?86[ -]?)?1[3-9]\d[ -]?\d{4}[ -]?\d{4}(?!\d)"), None),
    # git@host: and git@host/ are addresses of a repository, not of a person.
    ("email", "L3", re.compile(r"(?<![A-Za-z0-9._%+-])(?!git@[\w.-]+[:/])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b", re.A), None),
]


def redact_plain(text: str, min_level: str) -> tuple[str, list[dict]]:
    """What stands in the text as it is, without a look into encoded pieces."""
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


# Forms that anybody turns back into the text: Base64 (also over several lines), hexadecimal, and escapes for URL, HTML, Markdown and JSON.
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{24,}(?:\r?\n[ \t]*[A-Za-z0-9+/_-]{2,})*={0,2}")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[ :]?){15,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
_ESCAPED = re.compile(r"[\w.%&#;\\+/=:@~-]+")
_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}|&#?\w{2,8};|\\(?:[^\w\s]|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2})")


def unescape(text: str) -> str:
    """Escapes for URL, HTML, Markdown and JSON turned back into the text."""
    text = re.sub(r"\\(?:u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2}))", lambda m: chr(int(m[1] or m[2], 16)), text)
    return re.sub(r"\\([^\w\s])", r"\1", html.unescape(unquote(text)))


def _has_secret(raw: bytes) -> bool:
    text = raw.decode("utf-8", "replace")
    return any((v := m.groupdict().get("v") or m[0]) and v.isascii() and v.isprintable() or n == "private_key" for n, p in SECRETS for m in p.finditer(text))


def _redact_encoded(text: str) -> tuple[str, list[dict]]:
    """A secret in a form that can be turned back is removed with the whole encoded piece."""
    hits: list[dict] = []

    def removed() -> str:
        hits.append({"type": "secret", "name": "encoded", "level": "L4"})
        return "[已脱敏:encoded]"

    def b64(m: re.Match) -> str:
        s = re.sub(r"[\s=]", "", m[0]).replace("-", "+").replace("_", "/")
        for k in range(4):  # letters in front of the encoded piece shift it
            piece = s[k:]
            piece = piece[:-1] if len(piece) % 4 == 1 else piece
            if _has_secret(base64.b64decode(piece + "=" * (-len(piece) % 4))):
                return removed()
        return m[0]

    def escaped(m: re.Match) -> str:
        if not _ESCAPE.search(m[0]):
            return m[0]
        once = unescape(m[0])
        return removed() if any(redact_plain(t, "L4")[1] for t in dict.fromkeys((once, unescape(once)))) else m[0]

    text = _HEX.sub(lambda m: removed() if _has_secret(bytes.fromhex(re.sub(r"[ :]", "", m[0]))) else m[0], text)
    text = _BASE64.sub(b64, text)
    return _ESCAPED.sub(escaped, text) if _ESCAPE.search(text) else text, hits


def redact_sensitive(text: str, min_level: str = "L3") -> tuple[str, list[dict]]:
    """min_level L3 also removes e-mail addresses and phone numbers; L4 keeps them."""
    text, hits = redact_plain(text, min_level)
    text, more = _redact_encoded(text)
    return text, hits + more


_SECRET_KEY = re.compile(r"password|passwd|secret|token|api[_-]?key|authorization|credential|密码|口令", re.I)
_COUNT_KEY = re.compile(r"tokens$", re.I)  # max_tokens: 4096 is a number of tokens


def _redact_number(x, min_level: str):
    """A phone, identity or card number that came as a JSON number. Every other number stays a number: no card begins with 1, a timestamp in microseconds does."""
    text = str(int(x)) if isinstance(x, int) or x.is_integer() and abs(x) < 1e20 else ""
    if not 11 <= len(text) <= 19 or len(text) in (15, 16, 19) and text[0] not in "23456":
        return x
    out, hits = redact_plain(text, min_level)
    return out if hits else x


def redact_object(x, min_level: str = "L3", secret: bool = False):
    """Redact every string, number and field name in a JSON value. Everything below a field whose name says it is a secret is removed (`secret`)."""
    if isinstance(x, str):
        return ("[已脱敏:field]" if x else x) if secret else redact_sensitive(x, min_level)[0]
    if isinstance(x, list):
        return [redact_object(v, min_level, secret) for v in x]
    if isinstance(x, dict):
        # {"name": "Authorization", "value": "..."}: the name of the secret stands in a field of its own
        told = any(isinstance(x.get(k), str) and _SECRET_KEY.search(x[k]) and len(x[k]) <= 40 for k in ("name", "key", "header"))
        names = {k: redact_sensitive(str(k), min_level)[0] for k in x}
        out, taken = {}, {new for k, new in names.items() if new == k}  # a name that did not change is never given to another field
        for k, v in x.items():
            key, n = names[k], 1
            while key != k and key in taken:  # two redacted names look the same: number them, so that no field is lost
                n += 1
                key = f"{names[k]}#{n}"
            taken.add(key)
            below = bool(_SECRET_KEY.search(str(k))) and not (_COUNT_KEY.search(str(k)) and isinstance(v, (int, float))) or told and str(k).lower() == "value"
            out[key] = redact_object(v, min_level, secret or below)
        return out
    if isinstance(x, (int, float)) and not isinstance(x, bool):
        return ("[已脱敏:field]" if x else x) if secret else _redact_number(x, min_level)
    return x
