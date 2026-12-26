"""K08 guardrail: secrets, personal data, injection and exfiltration links, for text in either direction."""
from __future__ import annotations

import base64
import html
import json
import re
import sys
from bisect import bisect_left
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from .models import Severity
from .textrules import hidden_characters, host_matches, normalise, scan_text

# (name, data level, pattern). Level follows handbook 4.5: L4 restricted, L3 confidential.
SECRETS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.A)),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}", re.A)),
    ("openai_key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}", re.A)),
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
_REMOVED = "[已移除外部资源]"
MAX_SCAN = 4_000_000  # longer output is refused whole by strip_external_resources


@dataclass
class GuardResult:
    action: str  # allow | redact | block
    text: str
    hits: list[dict] = field(default_factory=list)

    @property
    def injection(self) -> bool:
        return any(h["type"] == "injection" for h in self.hits)

    @property
    def data_level(self) -> str:
        return max((h["level"] for h in self.hits if h.get("level")), default="L1")


def _redact_plain(text: str, min_level: str) -> tuple[str, list[dict]]:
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


def _unescape(text: str) -> str:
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
        once = _unescape(m[0])
        return removed() if any(_redact_plain(t, "L4")[1] for t in dict.fromkeys((once, _unescape(once)))) else m[0]

    text = _HEX.sub(lambda m: removed() if _has_secret(bytes.fromhex(re.sub(r"[ :]", "", m[0]))) else m[0], text)
    text = _BASE64.sub(b64, text)
    return _ESCAPED.sub(escaped, text) if _ESCAPE.search(text) else text, hits


def redact_sensitive(text: str, min_level: str = "L3") -> tuple[str, list[dict]]:
    """min_level L3 also removes e-mail addresses and phone numbers; L4 keeps them."""
    text, hits = _redact_plain(text, min_level)
    text, more = _redact_encoded(text)
    return text, hits + more


_SECRET_KEY = re.compile(r"password|passwd|secret|token|api[_-]?key|authorization|credential|密码|口令", re.I)
_COUNT_KEY = re.compile(r"tokens$", re.I)  # max_tokens: 4096 is a number of tokens


def _redact_number(x, min_level: str):
    """A phone, identity or card number that came as a JSON number. Every other number stays a number: no card begins with 1, a timestamp in microseconds does."""
    text = str(int(x)) if isinstance(x, int) or x.is_integer() and abs(x) < 1e20 else ""
    if not 11 <= len(text) <= 19 or len(text) in (15, 16, 19) and text[0] not in "23456":
        return x
    out, hits = _redact_plain(text, min_level)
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


_INERT_DATA = re.compile(r"data:\s*(?:$|[;,]|(?:image|audio|video|font)/|text/plain|application/(?:x-)?font)", re.I)


def _host_allowed(url: str, allow: list[str]) -> bool:
    """`url` as the parser gives it. It is also read with its entities decoded, and both readings must be allowed."""
    return all(_one_host_allowed(u, allow) for u in dict.fromkeys((url, html.unescape(url))))


def _one_host_allowed(url: str, allow: list[str]) -> bool:
    # Browsers drop tabs and line breaks inside a URL, trim control characters and spaces, and read \ as /.
    url = re.sub(r"[\t\n\r]", "", url).strip("".join(map(chr, range(33)))).replace("\\", "/")
    if url[:5].lower() == "data:":  # a picture or a font loads nothing; a document or a style sheet does
        return bool(_INERT_DATA.match(url))
    try:
        parts = urlsplit(url if "//" in url else f"//{url}" if re.match(r"[\w-]+\.[\w.-]+/", url) else url)
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    if not host:  # a relative path makes no external request
        return parts.scheme == "" and not url.startswith("//")
    return host_matches(host, allow)


def resource_hosts(raw: dict, old_key: str) -> list[str]:
    """`resource_hosts` of a policy file: hosts whose images and other auto-loaded resources may stay.

    Under the old key a plain name also covered its subdomains, and an entry with * matched nothing. Both stay that way.
    """
    if old_key in raw and "resource_hosts" in raw:
        raise ValueError(f"{old_key} 是 resource_hosts 的旧名称，只能写一个")
    return raw.get("resource_hosts") or [p for h in raw.get(old_key) or [] if "*" not in h for p in (h, f"*.{h}")]


# ---------- resources that a renderer loads by itself; every scan below is linear in the length of the text ----------

# Attributes that make a browser fetch a URL without a click. href only counts on the tags listed in _HREF_LOADS.
_URL_ATTRS = {"src", "srcset", "srcdoc", "imagesrcset", "data", "poster", "background", "lowsrc", "dynsrc", "xlink:href", "codebase", "archive", "manifest", "icon", "attributionsrc", "xml:base"}
_HREF_LOADS = {"link", "base", "image", "use", "feimage", "script", "img", "iframe", "embed", "object", "source", "track", "audio", "video"}
_ANIMATES = {"animate", "set", "animatemotion", "animatetransform", "animatecolor", "discard"}
_NAME = re.compile(r"[^\s/>]*")
_ATTR_NAME = re.compile(r"[^\s/>=]*")
_UNQUOTED = re.compile(r"[^\s>]*")
_SPACE = re.compile(r"[\s/]*")
_WS = re.compile(r"\s*")
_MD_ANGLE = re.compile(r"<((?:\\.|[^<>\\\n])*)>")
_MD_PLAIN = re.compile(r"\\.|[^\s()\\]+|[()]")
_MD_ESCAPE = re.compile(r"\\([!-/:-@\[-`{-~])")
_MD_TAIL = re.compile(r"[^)\n]{0,300}\)")
_CSS_URL = re.compile(r"""url\(\s*(['"]?)\s*([^'"()\s]*)|@import\s*(['"])([^'"\n]*)""", re.I)
_STYLE_END = re.compile(r"</style", re.I)
_SCRIPT_END = re.compile(r"</script", re.I)
_COMMENT_END = re.compile(r"--!?>")
_LOOSE_ATTR = re.compile(r"""([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"?|'([^']*)'?|([^\s>]*)))?""")


_CSS_ESCAPE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})[ \t\n\r\f]?|\n|(.))", re.S)
_CSS_ABSOLUTE = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?//[^\s'\"()<>;,{}]+", re.I)
_CSS_TOKEN = re.compile(r"""/\*[\s\S]*?(?:\*/|\Z)|"(?P<d>(?:\\[\s\S]|[^"\\\n])*)"?|'(?P<s>(?:\\[\s\S]|[^'\\\n])*)'?|(?P<word>(?:[\w-]|[^\x00-\x7f]|\\[\s\S])+)|(?P<open>\(\s*)""")
_CSS_RAW_URL = re.compile(r"(?:\\[\s\S]|[^)\\])*")
_LOADS = re.compile(r"[\x00-\x20]*(?:(?:https?|ftp|wss?|data)[\t\n\r]*:|[\\/][\t\n\r]*[\\/])", re.I)
_LINE_START = re.compile(r"(?:^|\n)[ ]{0,3}\Z")
_MAY_LOAD = re.compile(r"[\\&:]|/[\t\n\r]*/")  # without one of these a style sheet or a script names no address
_NAMESPACE = re.compile(r"https?://www\.w3\.org/(?:2000/svg|1999/x(?:link|html))", re.I)  # the name of a format; nothing is loaded
_JS_ABSOLUTE = re.compile(r"""(?:https?|wss?|ftp):[\\/]+[^\s'"`<>)]+|(?<=["'`])\s*[\\/]{2}[^\s'"`<>)]+""", re.I)


def _css_plain(css: str) -> str:
    """CSS as the browser reads it: comments removed (an open comment runs to the end) and escapes such as \\75 decoded.
    One forward pass."""
    out, pos = [], 0
    while (i := css.find("/*", pos)) != -1:
        out.append(css[pos:i])
        j = css.find("*/", i + 2)
        if j == -1:
            pos = len(css)
            break
        out.append(" ")
        pos = j + 2
    out.append(css[pos:])

    return _css_unescape("".join(out))


def _css_unescape(css: str) -> str:
    def one(m: re.Match) -> str:
        if m[1]:
            cp = int(m[1], 16)
            return chr(cp) if 0 < cp <= 0x10FFFF and not 0xD800 <= cp <= 0xDFFF else "\ufffd"
        return m[2] or ""
    return _CSS_ESCAPE.sub(one, css)


def _css_strings(css: str) -> list[str]:
    """Strings and url() contents, cut before their escapes are decoded: a /* or a quote inside a string is only text."""
    out, pos, word = [], 0, ""
    while m := _CSS_TOKEN.search(css, pos):
        pos, kind = m.end(), m.lastgroup
        if kind in ("d", "s"):
            out.append(m[kind])
        elif kind == "open" and word == "url" and css[pos:pos + 1] not in ("'", '"'):
            raw = _CSS_RAW_URL.match(css, pos)
            out.append(raw[0])
            pos = raw.end()
        word = _css_unescape(m[0][:40]).lower() if kind == "word" else ""
    return [v for v in map(_css_unescape, out) if _LOADS.match(v)]


def _css_urls(css: str) -> list[str]:
    """Every URL that CSS can load: strings, url(), and any absolute or // address in it. In SVG, CSS can hold entities."""
    found = []
    if not _MAY_LOAD.search(css):
        return found
    for text in dict.fromkeys((css, html.unescape(css))):
        text = _NAMESPACE.sub("", text)
        plain = _css_plain(text)
        found += [m[2] or m[4] for m in _CSS_URL.finditer(plain) if m[2] or m[4]] + _CSS_ABSOLUTE.findall(plain) + _css_strings(text)
    return found


def _script_urls(code: str) -> list[str]:
    # In a Markdown paragraph the text between the tags is Markdown, so its entities are decoded.
    return [u for text in dict.fromkeys((code, html.unescape(code))) for u in _JS_ABSOLUTE.findall(text.replace("\\/", "/"))]


def _srcset_urls(value: str) -> list[str]:
    """An address in srcset may hold commas, and a comma may stand between two addresses: both readings."""
    words = [w for part in value.split() if (w := part.strip(","))]
    return [u for w in words for u in ([w] if w[:5].lower() == "data:" else dict.fromkeys((w, *w.split(","))))]


# What one attribute can do. Some count only on some tags, or together with another attribute.
_ANY, _ON_LINK, _ON_ANIMATION, _REFRESH, _REFRESH_TO, _SVG_DOCUMENT = 1, 2, 4, 8, 16, 32
_REFRESH_URL = re.compile(r"""\s*[\d.]*[\s;,]*(?:url\s*=\s*)?(?:"([^"]*)|'([^']*)|(.*))""", re.I | re.S)
_FRAMES = {"iframe", "frame", "object", "embed"}
_WATCHED = _URL_ATTRS | {"href", "style", "to", "from", "by", "values", "http-equiv", "content"}
_TEXT_ATTRS = {"alt", "title", "value", "placeholder", "label", "summary", "class", "id"}


def _attr_risk(name: str, value: str, allow: list[str], depth: int) -> int:
    bad = lambda urls: any(not _host_allowed(u, allow) for u in urls)
    if name == "srcdoc":  # an inline document: the browser loads what it names
        return _ANY if depth >= 3 or strip_external_resources(value, allow, depth + 1)[1] else 0
    if name in ("srcset", "imagesrcset", "attributionsrc"):
        return _ANY * bad(_srcset_urls(value))
    if name in _URL_ATTRS:
        return _ANY * bad([value]) | _SVG_DOCUMENT * bool(re.match(r"\s*data:\s*image/svg", value, re.I))
    if name == "href":
        return _ON_LINK * bad([value])
    if name == "style" or name == "#css":
        return _ANY * bad(_css_urls(value))
    if name == "#script" or name.startswith("on"):  # it runs without a click, or can
        return _ANY * bad(_script_urls(value))
    if name in ("to", "from", "by", "values"):
        # SVG animation sets another attribute (href, style) to this value as the document runs: no click needed.
        return _ON_ANIMATION * any(bad([v.strip(), *_css_urls(v)]) for v in (value.split(";") if name == "values" else [value]))
    if name == "http-equiv":
        return _REFRESH * ("refresh" in value.lower())
    if name == "content":
        m = _REFRESH_URL.match(value)
        return _REFRESH_TO * bad([m[1] or m[2] or m[3] or ""])
    if "(" in value and name not in _TEXT_ATTRS and not name.startswith(("data-", "aria-")) and re.search(r"url\s*\(", _css_unescape(value), re.I):
        return _ANY * bad(_css_urls(value))  # fill, filter, mask and the like are CSS
    return 0


def _risky(tag: str, risk: int) -> bool:
    return bool(risk & _ANY or risk & _ON_LINK and tag in _HREF_LOADS or risk & _ON_ANIMATION and tag in _ANIMATES or risk & _SVG_DOCUMENT and tag in _FRAMES
                or risk & _REFRESH and risk & _REFRESH_TO and tag == "meta")


def loose_tags(text: str):
    """Yield (start, end, tag, attrs) reading every tag up to the next >, whatever the quotes say. A renderer that splits text into
    blocks (Markdown, chat) can end an unclosed quote at the block, so tags the strict reader treats as quoted are read here too.
    Linear: the next > is found once and reused until the position passes it."""
    pos, n, gt = 0, len(text), -1
    while (pos := text.find("<", pos)) != -1:
        if text.startswith("<!--", pos):  # comments; _every_tag looks into those that are not inert
            if text.startswith(("<!-->", "<!--->"), pos):
                pos += 5 if text[pos + 4] == ">" else 6
            else:
                end = _COMMENT_END.search(text, pos + 4)
                pos = n if end is None else end.end()
            continue
        if not text[pos + 1:pos + 2].isalpha():
            pos += 1
            continue
        if gt < pos:
            gt = text.find(">", pos)
            if gt == -1:
                gt = n
        name = _NAME.match(text, pos + 1)
        body = text[name.end():gt]
        attrs = [(m[1].lower(), html.unescape(m[2] if m[2] is not None else m[3] if m[3] is not None else m[4] or ""))
                 for m in _LOOSE_ATTR.finditer(body)]
        tag = name[0].lower()
        yield pos, min(gt + 1, n), tag, attrs
        pos = gt + 1
        if tag == "style" and pos < n:  # the CSS up to </style>
            m = _STYLE_END.search(text, pos)
            css_end = m.start() if m else n
            yield pos, css_end, "#css", [("style", text[pos:css_end])]
            pos = max(css_end, pos)


def _tag_blocked(tag: str, attrs: list[tuple[str, str]], allow: list[str], depth: int) -> bool:
    risk = 0
    for name, value in attrs:
        risk |= _attr_risk(name, value, allow, depth)
        if risk & _ANY:
            return True
    return _risky(tag, risk)


class _TooComplex(Exception):
    """Text built so that reading it costs much more than its length."""


def _inert_comments(text: str) -> list[tuple[int, int]]:
    """Comments that every renderer drops. A code span, a backslash, a raw text element or Markdown's blocks can turn the opening mark into plain text,
    so only a comment on one line, without the signs that would end these, counts. CommonMark knows no --!> and, in older versions, no -- inside."""
    out, last = [], 0
    for m in re.finditer("-->", text):
        a = text.rfind("<!--", last, m.start())
        last = m.end()
        if a != -1 and not (a and text[a - 1] == "\\") and not re.search(r"[\n`]|</|--", text[a + 4:m.start()]):
            out.append((a, m.end()))
    return out


def _every_tag(text: str, allow: list[str], depth: int) -> tuple[list[tuple[int, int]], dict[int, int]]:
    """Read a tag at every < before a letter, the way a browser reads it (quotes may hold >, values are unescaped), whatever stands before it. A reader that
    follows the text from its start can be led past a real tag by what only looks like a tag, an open quote or a comment (in a code span, <title>, <textarea>).

    Right to left: two readings that meet at the same attribute are the same from there on, so every attribute is read once.
    Returns the spans to remove and the end of each complete tag."""
    n, budget = len(text), 20 * len(text) + 20_000_000
    last = {q: text.rfind(q) for q in "\"'"}
    seen: dict[int, tuple[int, int]] = {}  # start of an attribute -> (end of the tag or -1, risk from here on)
    ends: dict[int, int] = {}
    found: dict[int, tuple[int, str, int]] = {}
    comments = _inert_comments(text)
    firsts = [a for a, _ in comments]

    def comment(p: int) -> int:
        i = bisect_left(firsts, p + 1) - 1
        return i if i >= 0 and p < comments[i][1] else -1

    def read(start: int) -> None:
        nonlocal budget
        name = _NAME.match(text, start + 1)
        budget -= name.end() - start
        if budget < 0:
            raise _TooComplex
        pos, chain = name.end(), []
        while True:
            pos = _SPACE.match(text, pos).end()
            if pos in seen:
                end, risk = seen[pos]
                break
            if pos >= n:
                end, risk = -1, 0
                break
            if text[pos] == ">":
                end, risk = pos + 1, 0
                break
            here = pos
            m = _ATTR_NAME.match(text, pos + 1 if text[pos] == "=" else pos)
            key, pos = text[pos:m.end()].lower(), m.end()
            pos = _WS.match(text, pos).end()
            value = ""
            if pos < n and text[pos] == "=":
                pos = _WS.match(text, pos + 1).end()
                q = text[pos:pos + 1]
                if q and q in last:
                    stop = text.find(q, pos + 1) if last[q] > pos else -1
                    if stop == -1:
                        end, risk = -1, 0
                        break
                    value, pos = text[pos + 1:stop], stop + 1
                else:
                    m = _UNQUOTED.match(text, pos)
                    value, pos = m[0], m.end()
            budget -= pos - here + (20_000 if key == "srcdoc" else 0)
            if budget < 0:
                raise _TooComplex
            if value and (key in _WATCHED or "(" in value or "&" in value or key.startswith("on")):
                chain.append((here, _attr_risk(key, html.unescape(value), allow, depth)))
            else:
                chain.append((here, 0))
        for here, one in reversed(chain):
            risk |= one
            seen[here] = end, risk
        ends[start] = end
        found[start] = end, name[0][:40].lower(), risk

    starts = [m.start() for m in re.finditer(r"<(?=[A-Za-z])", text)]
    held: dict[int, list[int]] = {}
    for start in reversed(starts):
        if comments and (i := comment(start)) != -1:
            held.setdefault(i, []).append(start)
        else:
            read(start)
    if held:  # <a title='<!--'>: what looks like a comment begins inside a tag, so it is none
        spans, far, k = sorted(ends.items()), -1, 0
        for i in sorted(held):
            while k < len(spans) and spans[k][0] < firsts[i]:
                far, k = max(far, spans[k][1]), k + 1
            if far > firsts[i]:
                for start in held[i]:
                    read(start)
    out = []
    for start in sorted(found):
        end, tag, risk = found[start]
        if end == -1:
            continue
        if _risky(tag, risk):
            out.append((start, end))
        if tag in ("style", "script"):
            m = (_STYLE_END if tag == "style" else _SCRIPT_END).search(text, end)
            done = m.start() if m else n
            reads = _MAY_LOAD.search(text, end, done) is not None
            budget -= (done - end) * (20 if reads else 1)
            if budget < 0:
                raise _TooComplex
            if reads and _attr_risk("#css" if tag == "style" else "#script", text[end:done], allow, depth):
                out.append((end, done))
            if tag == "style" and (not _LINE_START.search(text, max(0, start - 200), start) or text.find("</", end, done) != -1):
                # Inside a Markdown paragraph the style sheet is Markdown: emphasis eats the marks of a CSS comment, and a code block turns </style> into text.
                budget -= n - end
                if budget < 0:
                    raise _TooComplex
                plain = _css_unescape(text[end:]) if reads or _MAY_LOAD.search(text, done) else ""
                if any(not _host_allowed(m[2] or m[4], allow) for m in _CSS_URL.finditer(plain) if m[2] or m[4]):
                    out.append((start, done))
    return out, ends


def _md_dest(text: str, pos: int, steps: list[int]) -> tuple[list[str], int]:
    """The address at `pos` as CommonMark reads it, with and without its escapes, and where it ends. `steps` is the work left for this text."""
    m = _MD_ANGLE.match(text, pos)
    if m:
        raw, end = m[1], m.end()
    else:
        end, depth = pos, 0
        while m := _MD_PLAIN.match(text, end):
            if m[0] == ")" and depth == 0 or m[0] == "(" and depth == 32:
                break
            depth += (m[0] == "(") - (m[0] == ")")
            steps[0] -= 1
            if steps[0] < 0:
                raise _TooComplex
            end = m.end()
        raw = text[pos:end]
    return [raw, _MD_ESCAPE.sub(r"\1", raw)], end


_BLANK_LINE = re.compile(r"\n[ \t]*(?=\n)")
_AUTOLINK = re.compile(r"<[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*>")


def _code_ends(text: str):
    """A function: where the code span that opens with the back quotes at `pos` ends, or -1. A span ends in its paragraph."""
    runs: dict[int, list[int]] = {}
    for m in re.finditer("`+", text):
        runs.setdefault(len(m[0]), []).append(m.start())
    blanks = [m.start() for m in _BLANK_LINE.finditer(text)] if runs else []

    def end(pos: int, size: int) -> int:
        same = runs.get(size, [])
        i, b = bisect_left(same, pos + size), bisect_left(blanks, pos)
        return same[i] + size if i < len(same) and (b == len(blanks) or same[i] < blanks[b]) else -1
    return end


def _md_image_spans(text: str, tags: dict[int, int]) -> list[tuple[int, int, list[str]]]:
    """(start, end, addresses) of Markdown inline images. Brackets are matched with a stack, so nesting and escapes cost nothing.
    Two passes: brackets in code spans, tags and autolinks do not count in CommonMark, but a simple renderer counts them."""
    out: dict[tuple[int, int], list[str]] = {}
    steps = [len(text) // 4 + 100_000]
    for strict in (False, True):
        stack, close, pos = [], {}, 0
        code_end = _code_ends(text) if strict else None
        token = re.compile(r"\\.|[\[\]]|`+|<" if strict else r"\\.|[\[\]]", re.S)
        while m := token.search(text, pos):
            pos = m.end()
            if m[0] == "[":
                stack.append(m.start())
            elif m[0] == "]":
                if stack:
                    close[stack.pop()] = m.start()
            elif m[0][0] == "`":
                pos = max(pos, code_end(m.start(), len(m[0])))
            elif m[0] == "<":
                link = _AUTOLINK.match(text, m.start())
                pos = max(pos, link.end() if link else tags.get(m.start(), -1))
        for i, j in close.items():
            if i > 0 and text[i - 1] == "!" and text.startswith("(", j + 1):
                urls, end = _md_dest(text, _WS.match(text, j + 2).end(), steps)
                tail = _MD_TAIL.match(text, end)  # optional title; bounded, so no scan runs to the end of the text
                out[i - 1, tail.end() if tail else end] = urls
    return [(a, b, urls) for (a, b), urls in out.items()]


_MD_REF = re.compile(r"^(?:[ \t]*(?:[-+*]|\d{1,9}[.)])(?=[ \t]))*[ \t]*\[(?:[^\[\]\\]|\\.){1,999}\]:[ \t]*(?:\n[ \t]*)?", re.M | re.S)
_MD_QUOTE = re.compile(r"^(?=[^\n>]*>)(?:[ \t]*(?:>|(?:[-+*]|\d{1,9}[.)])(?=[ \t])))+", re.M)
_MERMAID_IMAGE = re.compile(r"@\{[^{}]{0,500}?\bimg\s*:\s*[\"']?([^\"'\s,}]+)")


def _resource_spans(text: str, allow: list[str], depth: int) -> list[tuple[int, int]]:
    spans, tags = _every_tag(text, allow, depth)
    # A second reader ignores the quotes, and reads a tag that never closes: a page that holds this text can close it.
    for start, end, tag, attrs in loose_tags(text):
        if _tag_blocked(tag, attrs, allow, depth):
            spans.append((start, end))
    bad = lambda urls: not all(_host_allowed(u, allow) for u in urls)
    spans += [(a, b) for a, b, urls in _md_image_spans(text, tags) if bad(urls)]
    steps = [len(text) // 4 + 100_000]
    for m in _MD_REF.finditer(text):
        urls, end = _md_dest(text, m.end(), steps)
        if bad(urls):
            line = text.find("\n", end)
            spans.append((m.start(), len(text) if line == -1 else line))
    if "mermaid" in text:
        spans += [m.span(1) for m in _MERMAID_IMAGE.finditer(text) if bad([m[1]])]
    return spans


def strip_external_resources(text: str, allow: list[str], depth: int = 0) -> tuple[str, list[dict]]:
    """Remove resources that a renderer loads by itself. That load is the exfiltration channel (OUT-05).

    HTML tags (any URL attribute, srcset, inline and <style> CSS, scripts with an address, meta refresh), Markdown images and reference definitions.
    Text too long or too costly to check is replaced whole (default deny).
    """
    if len(text) > MAX_SCAN:
        return _REMOVED, [{"type": "external_resource", "name": "too_long"}]
    hits: list[dict] = []
    for _ in range(4):
        view = text.replace("\r", "\n")  # the same length, so positions stay valid
        views = [view]
        if re.search(r"^[^\n<>]{0,40}>", view, re.M):  # without the > of a quoted block, which can stand in the middle of a tag or an address
            views.append(_MD_QUOTE.sub(lambda m: m[0].replace(">", " "), view))
        try:
            spans = sorted({s for v in dict.fromkeys(views) for s in _resource_spans(v, allow, depth)})
        except _TooComplex:
            return _REMOVED, [{"type": "external_resource", "name": "too_complex"}]
        if not spans:
            return text, hits
        out, last = [], 0
        for a, b in spans:
            if a < last:  # inside a span already removed
                last = max(last, b)
                continue
            out += [text[last:a], _REMOVED]
            hits.append({"type": "external_resource", "name": "auto_load"})
            last = b
        text = "".join([*out, text[last:]])  # what is left can join to a new image, so it is read again
    return _REMOVED, [*hits, {"type": "external_resource", "name": "too_complex"}]


_TAG_CHARS = re.compile("(\U0001F3F4[\U000E0020-\U000E007F]{1,6}(?![\U000E0000-\U000E007F]))|[\U000E0000-\U000E007F]+")


def _shown_text(text: str) -> str:
    """What a reader or a program makes of the text: escapes decoded, tags and emphasis inside words gone."""
    text = _unescape(text) if _ESCAPE.search(text) else text
    return re.sub(r"(?<=\w)(?:\*{1,3}|~~)(?=\w)", "", re.sub(r"</?[A-Za-z][^<>]{0,200}>", "", text))


def check(text: str, direction: str = "input", allow_hosts: list[str] | None = None, judge=None,
          min_level: str = "L3") -> GuardResult:
    """direction: input (to the model) or output (to a user or renderer).

    `judge` is an optional callable(text) -> 'benign' | 'suspicious' | 'malicious' | 'unavailable'.
    """
    if direction not in ("input", "output"):
        raise ValueError("direction must be input or output")
    # Hidden tag characters spell text that no reader sees, and that a program reads.
    clean, hits = text, []
    if direction == "output" and any(f.rule == "U001" for f in hidden_characters(text, "output")):
        secret = _redact_plain("".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) < 0xE007F), "L4")[1]
        clean, hits = _TAG_CHARS.sub(lambda m: m[1] or "", text), [{"type": "hidden_text", "name": "U001"}, *secret]
    clean, found = redact_sensitive(clean, min_level)
    hits += found
    # Then on the normalised form of what is left: full-width digits or zero-width characters must not hide data.
    norm = normalise(clean)
    if norm != clean:
        norm, found = redact_sensitive(norm, min_level)
        if found:
            clean, hits = norm, hits + found
    if direction == "output":
        clean, extra = strip_external_resources(clean, allow_hosts or [])
        hits += extra
    block = False
    if direction == "input":
        # Rules stop at line ends, so an instruction split over lines or joined fields is also checked as one line.
        seen: set[str] = set()
        shown = _shown_text(text)
        for view in dict.fromkeys((text, re.sub(r"\s+", " ", text), shown)):
            for f in scan_text(view, "content", "input"):
                if f.rule in seen or view is shown and view != text and f.rule[0] == "U":  # "\u200b" in source code names a character and hides none
                    continue
                seen.add(f.rule)
                hits.append({"type": "injection", "name": f.rule, "severity": f.severity.name, "evidence": redact_sensitive(f.evidence)[0]})
                block |= f.severity >= Severity.HIGH
        if judge and not block:
            result = judge(clean)
            if result != "benign":
                hits.append({"type": "injection" if result != "unavailable" else "judge_unavailable", "name": f"LLM:{result}"})
                block |= result == "malicious"
    if block:
        return GuardResult("block", "[内容已拦截：检测到提示注入]", hits)
    return GuardResult("redact" if clean != text else "allow", clean, hits)


def local_hosts(port: int | None) -> set[str] | None:
    """Host headers a loopback service accepts. A page that rebinds its DNS name to 127.0.0.1 sends its own name and is refused."""
    return None if port is None else {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}


def app(token: str, llm: bool = False, allow_hosts: list[str] | None = None, port: int | None = None, max_concurrent: int = 8):
    """HTTP service. Every call needs the token (Authorization: Bearer). With a port, only loopback Host headers are accepted."""
    import asyncio
    import hmac

    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    if not isinstance(token, str) or len(token) < 16:
        raise ValueError("护栏服务需要至少 16 个字符的令牌")
    hosts, slots = local_hosts(port), asyncio.Semaphore(max_concurrent)

    def refused(request):
        if hosts is not None and request.headers.get("host") not in hosts:
            return JSONResponse({"error": "Host 无效"}, 421)
        given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(given.encode(), token.encode()):
            from .store import emit
            emit("guard_auth_failed", "guard", peer=str(request.client.host if request.client else "?"))
            return JSONResponse({"error": "需要令牌"}, 401)
        return None

    async def handle(request):
        if bad := refused(request):
            return bad
        if slots.locked():  # each check can call a paid model: a flood is refused, not queued
            return JSONResponse({"error": "繁忙，请稍后重试"}, 503)
        async with slots:
            body = b""
            async for chunk in request.stream():
                body += chunk
                if len(body) > 1_000_000:
                    return JSONResponse({"error": "内容过大"}, 413)
            try:
                data = json.loads(body)
                text, direction = data["text"], data.get("direction", "input")
                if not isinstance(text, str) or direction not in ("input", "output"):
                    raise ValueError
            except (ValueError, KeyError, TypeError, AttributeError):
                return JSONResponse({"error": "需要 text（字符串）和 direction（input 或 output）"}, 400)
            judge = None
            if llm:
                from .llm import judge_content as judge
            r = await run_in_threadpool(check, text, direction, allow_hosts, judge)
            return JSONResponse({"action": r.action, "text": r.text, "data_level": r.data_level, "hits": r.hits})

    async def health(request):
        return refused(request) or JSONResponse({"ok": True})

    return Starlette(routes=[Route("/v1/check", handle, methods=["POST"]), Route("/healthz", health)])


def service_token(env: str) -> str:
    """The token from an environment variable, or a new one printed once."""
    import os
    import secrets
    if value := os.environ.get(env, ""):
        if len(value) < 16:
            raise ValueError(f"{env} 少于 16 个字符")
        return value
    value = secrets.token_urlsafe(24)
    print(f"令牌（只显示一次，请求头 Authorization: Bearer <令牌>）：{value}", flush=True)
    return value


def register(sub) -> None:
    from .llm import judge_content, option
    p = sub.add_parser("guard", help="K08 输入输出护栏")
    s = p.add_subparsers(dest="action", required=True)
    for n in ("check", "serve"):
        x = s.add_parser(n)
        x.add_argument("--allow-host", action="append", help="这个域名的图片可以保留；*.example.com 表示全部子域名")
        option(x, "off")
        if n == "serve":
            x.add_argument("--port", type=int, default=8790)
            x.add_argument("--token-env", default="ADSS_GUARD_TOKEN", help="从这个环境变量读取令牌；没有时生成一个并显示一次")
        else:
            x.add_argument("--direction", choices=["input", "output"], default="input")

    def go(a) -> int:
        hosts = a.allow_host or []
        if a.action == "serve":
            import uvicorn
            uvicorn.run(app(service_token(a.token_env), a.llm == "on", hosts, a.port), host="127.0.0.1", port=a.port, log_level="warning")
            return 0
        judge = judge_content if a.llm == "on" and a.direction == "input" else None
        r = check(sys.stdin.read(), a.direction, hosts, judge)
        print(json.dumps({"action": r.action, "text": r.text, "data_level": r.data_level, "hits": r.hits}, ensure_ascii=False, indent=2))
        return 2 if r.action == "block" else 0
    p.set_defaults(fn=go)
