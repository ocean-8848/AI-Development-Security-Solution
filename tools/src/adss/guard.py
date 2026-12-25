"""K08 guardrail: secrets, personal data, injection and exfiltration links, for text in either direction."""
from __future__ import annotations

import html
import json
import re
import sys
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .models import Severity
from .textrules import host_matches, normalise, scan_text

# (name, data level, pattern). Level follows handbook chapter 01, section 4.2: L4 restricted, L3 confidential.
SECRETS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}")),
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


def _host_allowed(url: str, allow: list[str]) -> bool:
    # Browsers drop tabs and line breaks inside a URL, trim spaces and read \ as /.
    url = re.sub(r"[\t\n\r]", "", html.unescape(url)).strip(" \f\x00\x0b").replace("\\", "/")
    try:
        parts = urlsplit(url if "//" in url else f"//{url}" if re.match(r"[\w-]+\.[\w.-]+/", url) else url)
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    if not host:  # relative path or data: URI makes no external request
        return parts.scheme.lower() in ("", "data") and not url.startswith("//")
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
_URL_ATTRS = {"src", "srcset", "srcdoc", "imagesrcset", "data", "poster", "background", "lowsrc", "dynsrc", "xlink:href", "codebase", "archive", "manifest", "icon"}
_HREF_LOADS = {"link", "base", "image", "use", "feimage", "script", "img", "iframe", "embed", "object", "source", "track", "audio", "video"}
_ANIMATES = {"animate", "set", "animatemotion", "animatetransform", "animatecolor", "discard"}
_NAME = re.compile(r"[^\s/>]*")
_ATTR_NAME = re.compile(r"[^\s/>=]*")
_UNQUOTED = re.compile(r"[^\s>]*")
_SPACE = re.compile(r"[\s/]*")
_WS = re.compile(r"\s*")
_MD_DEST = re.compile(r"\s*(?:<([^<>\n]*)>|([^\s()<>]*))")
_MD_TAIL = re.compile(r"[^)\n]{0,300}\)")
_CSS_URL = re.compile(r"""url\(\s*(['"]?)\s*([^'"()\s]*)|@import\s*(['"])([^'"\n]*)""", re.I)
_STYLE_END = re.compile(r"</style", re.I)
_COMMENT_END = re.compile(r"--!?>")
_LOOSE_ATTR = re.compile(r"""([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"?|'([^']*)'?|([^\s>]*)))?""")


_CSS_ESCAPE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})[ \t\n\r\f]?|\n|(.))", re.S)
_CSS_ABSOLUTE = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?//[^\s'\"()<>;,{}]+", re.I)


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

    def unescape(m: re.Match) -> str:
        if m[1]:
            cp = int(m[1], 16)
            return chr(cp) if 0 < cp <= 0x10FFFF and not 0xD800 <= cp <= 0xDFFF else "\ufffd"
        return m[2] or ""
    return _CSS_ESCAPE.sub(unescape, "".join(out))


def _css_urls(css: str) -> list[str]:
    """Every URL that CSS can load: url(), image-set() and @import strings, and any absolute or // address in it."""
    plain = _css_plain(css)
    found = [m[2] or m[4] for m in _CSS_URL.finditer(plain) if m[2] or m[4]]
    return found + _CSS_ABSOLUTE.findall(plain)


def _srcset_urls(value: str) -> list[str]:
    return [c.strip().split()[0] for c in value.split(",") if c.strip()]


def _tag_urls(tag: str, attrs: list[tuple[str, str]]) -> list[str]:
    urls = []
    for name, value in attrs:
        if name == "srcdoc":
            continue  # a document of its own: checked as a whole by _tag_blocked
        if name in ("srcset", "imagesrcset"):
            urls += _srcset_urls(value)
        elif name in _URL_ATTRS or (name == "href" and tag in _HREF_LOADS):
            urls.append(value)
        elif name == "style":
            urls += _css_urls(value)
        elif name in ("to", "from", "by", "values") and tag in _ANIMATES:
            # SVG animation sets another attribute (href, style) to this value as the document runs: no click needed.
            for v in value.split(";") if name == "values" else [value]:
                urls += [v.strip(), *_css_urls(v)]
        elif name == "content" and tag == "meta" and re.search(r"url\s*=", value, re.I):
            urls.append(re.split(r"url\s*=\s*", value, maxsplit=1, flags=re.I)[1].strip("'\" "))
    return urls


def html_tags(text: str):
    """Yield (start, end, tag, attrs) for each start tag, the way a browser tokenizer reads it: quotes may hold >, values are
    unescaped. One pass; the position only moves forward. A tag still open at the end of the text is dropped, as browsers do."""
    pos, n = 0, len(text)
    while (pos := text.find("<", pos)) != -1:
        if text.startswith("<!--", pos):
            if text.startswith(("<!-->", "<!--->"), pos):  # HTML5: an empty comment that closes at once
                pos += 5 if text[pos + 4] == ">" else 6
                continue
            end = _COMMENT_END.search(text, pos + 4)  # --> or --!>
            pos = n if end is None else end.end()
            continue
        nxt = text[pos + 1:pos + 2]
        if not nxt.isalpha():
            if nxt in ("/", "!", "?"):
                end = text.find(">", pos)
                pos = n if end == -1 else end + 1
            else:
                pos += 1
            continue
        start = pos
        name = _NAME.match(text, pos + 1)
        tag, pos = name[0].lower(), name.end()
        attrs, closed = [], False
        while pos < n:
            pos = _SPACE.match(text, pos).end()
            if pos >= n:
                break
            if text[pos] == ">":
                closed = True
                pos += 1
                break
            m = _ATTR_NAME.match(text, pos + 1 if text[pos] == "=" else pos)
            key, pos = text[pos:m.end()].lower(), m.end()
            pos = _WS.match(text, pos).end()
            value = ""
            if pos < n and text[pos] == "=":
                pos = _WS.match(text, pos + 1).end()
                if pos < n and text[pos] in "\"'":
                    end = text.find(text[pos], pos + 1)
                    if end == -1:
                        pos = n
                        break
                    value, pos = text[pos + 1:end], end + 1
                else:
                    m = _UNQUOTED.match(text, pos)
                    value, pos = m[0], m.end()
            attrs.append((key, html.unescape(value)))
        if not closed:
            return
        yield start, pos, tag, attrs
        if tag == "style":
            m = _STYLE_END.search(text, pos)
            css_end = m.start() if m else n
            yield pos, css_end, "#css", [("style", text[pos:css_end])]
            pos = css_end


def loose_tags(text: str):
    """Yield (start, end, tag, attrs) reading every tag up to the next >, whatever the quotes say. A renderer that splits text into
    blocks (Markdown, chat) can end an unclosed quote at the block, so tags the strict reader treats as quoted are read here too.
    Linear: the next > is found once and reused until the position passes it."""
    pos, n, gt = 0, len(text), -1
    while (pos := text.find("<", pos)) != -1:
        if text.startswith("<!--", pos):  # comments are inert in every renderer, as in html_tags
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
        if tag == "style" and pos < n:  # the CSS up to </style>, read the same way html_tags reads it
            m = _STYLE_END.search(text, pos)
            css_end = m.start() if m else n
            yield pos, css_end, "#css", [("style", text[pos:css_end])]
            pos = max(css_end, pos)


def _tag_blocked(tag: str, attrs: list[tuple[str, str]], allow: list[str], depth: int) -> bool:
    if any(not _host_allowed(u, allow) for u in _tag_urls(tag, attrs)):
        return True
    for name, value in attrs:
        if name == "srcdoc":  # an inline document: the browser loads what it names
            if depth >= 3 or strip_external_resources(value, allow, depth + 1)[1]:
                return True
    return False


def _md_image_spans(text: str) -> list[tuple[int, int, str]]:
    """(start, end, url) of Markdown inline images. Brackets are matched with one stack pass, so nesting and escapes cost nothing."""
    out, stack, close = [], [], {}
    for m in re.finditer(r"\\.|[\[\]]", text, re.S):
        if m[0] == "[":
            stack.append(m.start())
        elif m[0] == "]" and stack:
            close[stack.pop()] = m.start()
    for i, j in close.items():
        if i > 0 and text[i - 1] == "!" and text.startswith("(", j + 1):
            d = _MD_DEST.match(text, j + 2)
            tail = _MD_TAIL.match(text, d.end())  # optional title; bounded, so no scan runs to the end of the text
            out.append((i - 1, tail.end() if tail else d.end(), d[1] if d[1] is not None else d[2]))
    return out


_MD_REF = re.compile(r"^[ ]{0,3}\[(?:[^\]\\\n]|\\.){1,999}\]:[ \t]*(?:\n[ \t]*)?<?([^\s<>]+)>?[^\n]*", re.M)


def strip_external_resources(text: str, allow: list[str], depth: int = 0) -> tuple[str, list[dict]]:
    """Remove resources that a renderer loads by itself. That load is the exfiltration channel (OUT-05).

    HTML tags (any URL attribute, srcset, inline and <style> CSS, meta refresh), Markdown images and reference definitions.
    Text too long to check is replaced whole (default deny).
    """
    if len(text) > MAX_SCAN:
        return _REMOVED, [{"type": "external_resource", "name": "too_long"}]
    spans: list[tuple[int, int]] = []
    # Two readers: the strict one follows quotes like a browser; the loose one does not. A tag either one finds is checked.
    for reader in (html_tags, loose_tags):
        for start, end, tag, attrs in reader(text):
            if _tag_blocked(tag, attrs, allow, depth):
                spans.append((start, end))
    spans += [(a, b) for a, b, u in _md_image_spans(text) if not _host_allowed(u, allow)]
    spans += [(m.start(), m.end()) for m in _MD_REF.finditer(text) if not _host_allowed(m[1], allow)]
    hits: list[dict] = []
    out, last = [], 0
    for a, b in sorted(spans):
        if a < last:  # inside a span already removed
            if b > last:
                last = b
            continue
        out += [text[last:a], _REMOVED]
        hits.append({"type": "external_resource", "name": "auto_load"})
        last = b
    out.append(text[last:])
    return "".join(out), hits


def check(text: str, direction: str = "input", allow_hosts: list[str] | None = None, judge=None,
          min_level: str = "L3") -> GuardResult:
    """direction: input (to the model) or output (to a user or renderer).

    `judge` is an optional callable(text) -> 'benign' | 'suspicious' | 'malicious' | 'unavailable'.
    """
    if direction not in ("input", "output"):
        raise ValueError("direction must be input or output")
    # Detect on the normalised form too: full-width digits or zero-width characters must not hide data.
    clean, hits = redact_sensitive(text, min_level)
    norm = normalise(text)
    if norm != text:
        norm_clean, norm_hits = redact_sensitive(norm, min_level)
        if len(norm_hits) > len(hits):
            clean, hits = norm_clean, norm_hits
    if direction == "output":
        clean, extra = strip_external_resources(clean, allow_hosts or [])
        hits += extra
    block = False
    if direction == "input":
        # Rules stop at line ends, so an instruction split over lines or joined fields is also checked as one line.
        seen: set[str] = set()
        for view in dict.fromkeys((text, re.sub(r"\s+", " ", text))):
            for f in scan_text(view, "content", "input"):
                if f.rule in seen:
                    continue
                seen.add(f.rule)
                hits.append({"type": "injection", "name": f.rule, "severity": f.severity.name, "evidence": f.evidence})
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
