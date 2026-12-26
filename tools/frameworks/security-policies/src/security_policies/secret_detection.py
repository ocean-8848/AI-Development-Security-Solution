"""K11 secrets in a text: known formats and values with high entropy. Used by every check that reads code or configuration.

A value without quotes in a program is an expression and no secret: `password = form.password`. In a string that runs over several lines a value of the same shape,
names without a digit, is taken for an expression too, and is not found."""
from __future__ import annotations

import bisect
import math
import re
from collections import Counter

from inspection_runtime.changed_lines import TEST
from inspection_runtime.data_types import Finding, Severity
from inspection_runtime.state_store import sha
from .redaction import SECRETS

_ASSIGN = re.compile(r"(?i)(?:secret|token|key|passw(?:or)?d|credential|auth)[\w.-]{0,20}[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/_=.-]{20,120})[\"']")
PLACEHOLDER = re.compile(r"(?i)example|placeholder|dummy|changeme|your[_-]|xxxx|\.\.\.|<|\$\{|vault://|kms://|0000000")
IGNORE = re.compile(r"adss:allow-secret")
_CODE = re.compile(r"(?:import\.meta|self|this|config|settings|cfg|req|request)\.\w|[A-Za-z_][\w.]*\(|[A-Za-z_]\w*[)\]}]+$")  # an expression, not a value
_PROGRAM = re.compile(r"\.(?:py|[cm]?[jt]sx?|vue|svelte|astro|html?|go|java|kt|cs|swift|scala|dart|rs|rb|php|tf)$", re.I)  # here text needs quotes
_STYLED = re.compile(r"\.(?:css|s[ac]ss|less|vue|svelte|astro|html?|[jt]sx?)$", re.I)
_NAMES = re.compile(r"!?[A-Za-z_$][\w$]*(?:(?:\.|\?\.|!\.)[A-Za-z_$][\w$]*)*(?P<end>(?:[)\]}\[]\S*)?)")
_SELECTOR = re.compile(r"(?:focus|hover|active|disabled|enabled|invalid|valid|required|optional|placeholder-shown|user-invalid|read-only|autofill)\b[\w-]*$")
_SAMPLE_JWT = "eyJzdWIiOiIxMjM0NTY3ODkwIi"  # {"sub":"1234567890": the token that jwt.io shows to everybody
# What only a check of new code leaves out, see `development` in scan_lines
_SAMPLE_FILE = re.compile(TEST.pattern + r"|(^|/)(samples?|examples?|fixtures?|testdata|__mocks__)/|\.(example|sample|template|dist)$")
_USUAL = re.compile(r"(?i)(?:(?:my|test|dev|demo|fake|some|new|old|wrong|bad|the|user|admin|db|root|postgres|mysql)[-_ ]?)?(?:pass(?:word|wd|phrase)?|secret|token|api[-_]?key|credentials?)[-_]?\d{0,4}|postgres")  # the last one is the default of the image
_NEAR = re.compile(r"(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|host\.docker\.internal|[A-Za-z][\w-]*)(?=[:/?#\s\"'`<>,;)}]|\Z)")
_NOWHERE = re.compile(r"(?i)(?:[\w-]+\.)*(?:example\.(?:com|org|net)|example|invalid|test)(?![\w.-])")  # names that are reserved for samples
_WORD = re.compile(r"[A-Za-z_-]{1,20}\d{0,4}")
_KEY_BODY = re.compile(r"-----BEGIN [^-]+-----[\s\S]{0,200}?[A-Za-z0-9+/]{40}")


def entropy(s: str) -> float:
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values()) if s else 0.0


def _random(value: str) -> bool:
    return len(value) >= 20 and entropy(value) >= 4.0 and bool(re.search(r"\d", value)) and "0123456789" not in value


def _expression(text: str, file: str, m: re.Match, starts: list[int], quotes: list[list[int]]) -> bool:
    """An unquoted value that the program works out: names with dots, or one name.
    `quotes`: where each kind of quote stands, for a program; an odd number of one before the value on its line means that it is in a string.
    Names with a digit only where the code goes on after them, because Tr0ub4dor.x can be a real one."""
    v, start, end = m["v"], m.start("v"), m.end("v")
    if text[start - 1] == ":" and _STYLED.search(file) and _SELECTOR.match(v):  # input#password:focus-visible
        return True
    if not quotes:
        return False
    line = starts[bisect.bisect_right(starts, start) - 1]
    if any((bisect.bisect_left(q, start) - bisect.bisect_left(q, line)) % 2 for q in quotes) or start - line < 1000 and re.search(r"(?:^|\s)#\s|//|^\s*\*", text[line:start]):  # or in a comment
        return False
    if v[0] in "([" or file.lower().endswith(".tf") and re.match(r"(?:var|local|data|module)\.\w", v):
        return True
    return bool((n := _NAMES.fullmatch(v)) and (n["end"] or text[end:end + 1] in (";", ",") or text[end:end + 1] not in ('"', "'") and not re.search(r"\d", v)))


def _usual(rule: str, value: str, file: str, text: str, end: int) -> bool:
    """What developers write every day, and what opens nothing outside their own computer."""
    if rule == "private_key":
        return not _KEY_BODY.match(value)  # code that looks for the header
    if rule == "url_password":
        return bool(_NEAR.match(text, end + 1) and _WORD.fullmatch(value) or _NOWHERE.match(text, end + 1))
    return rule in ("assigned_secret", "auth_header", "high_entropy") and (bool(_USUAL.fullmatch(value) or re.search(r"[\u4e00-\u9fff]", value)) or bool(_SAMPLE_FILE.search(file)) and not _random(value))


def scan_lines(text: str, file: str, development: bool = False) -> list[tuple[Finding, str]]:
    """Findings with a fingerprint. Evidence never holds the secret.

    `development`: for a check of new code on the way to a commit. It leaves out simple passwords of a database on the same computer or of a service in the same Compose file, addresses that are reserved for samples,
    words such as password123, prose, and in tests and samples every password and header that is not a random value. A scan of what is there or deployed reports them all."""
    out, seen = [], set()
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    quotes = [[m.start() for m in re.finditer(q, text)] for q in "\"'`"] if _PROGRAM.search(file) else []

    def add(rule: str, value: str, pos: int, sev: Severity, end: int = 0) -> None:
        n = bisect.bisect_right(starts, pos)
        line = text[starts[n - 1]:text.find("\n", pos) if text.find("\n", pos) >= 0 else None]
        if (value, n) in seen or IGNORE.search(line) or PLACEHOLDER.search(value) or (rule == "assigned_secret" and _CODE.match(value)) \
                or _SAMPLE_JWT in value or development and _usual(rule, value, file, text, end):
            return
        seen.add((value, n))
        out.append((Finding(f"SEC-{rule}", sev, "疑似密钥", file, n, f"{value[:4]}…（{len(value)} 个字符）", "IAM-11"), sha(f"{rule}:{value}")[:20]))

    for name, pattern in SECRETS:
        for m in pattern.finditer(text):
            if name == "assigned_secret" and (not m["o"] and _expression(text, file, m, starts, quotes) or text.endswith("existing", 0, m.start())):  # existingSecret of a Helm chart is a name
                continue
            add(name, m.groupdict().get("v") or m.group(0), m.start(), Severity.MEDIUM if name == "assigned_secret" else Severity.HIGH, m.end("v") if "v" in m.groupdict() else m.end())
    for m in _ASSIGN.finditer(text):
        if entropy(m[1]) >= 4.0 and re.search(r"\d", m[1]):
            add("high_entropy", m[1], m.start(1), Severity.MEDIUM)
    return out
