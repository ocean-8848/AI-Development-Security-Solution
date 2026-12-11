"""K08 guardrail: secrets, personal data, injection and exfiltration links, for text in either direction."""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .models import Severity
from .textrules import host_matches, normalise, scan_text

# (name, data level, pattern). Level follows handbook 4.5: L4 restricted, L3 confidential.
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
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?(?P<u>[^)\s>]+)[^)]*\)")
_HTML_SRC = re.compile(r"<(?:img|iframe|script|video|audio|source|object|embed|link)\b[^>]*?\b(?:src|href|data)\s*=\s*[\"']?(?P<u>[^\"'\s>]+)[^>]*>", re.I)
_MD_REF = re.compile(r"^[ \t]*\[[^\]]+\]:\s*<?(?P<u>(?:https?:)?//\S+?)>?\s*$", re.M)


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
    try:
        parts = urlsplit(url if "//" in url else f"//{url}" if re.match(r"[\w-]+\.[\w.-]+/", url) else url)
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    if not host:  # relative path or data: URI makes no external request
        return parts.scheme in ("", "data")
    return host_matches(host, allow)


def resource_hosts(raw: dict, old_key: str) -> list[str]:
    """`resource_hosts` of a policy file: hosts whose images and other auto-loaded resources may stay.

    Under the old key a plain name also covered its subdomains, and an entry with * matched nothing. Both stay that way.
    """
    if old_key in raw and "resource_hosts" in raw:
        raise ValueError(f"{old_key} 是 resource_hosts 的旧名称，只能写一个")
    return raw.get("resource_hosts") or [p for h in raw.get(old_key) or [] if "*" not in h for p in (h, f"*.{h}")]


def strip_external_resources(text: str, allow: list[str]) -> tuple[str, list[dict]]:
    """Remove resources that a renderer loads by itself. That load is the exfiltration channel (OUT-05)."""
    hits: list[dict] = []

    def repl(m: re.Match) -> str:
        if _host_allowed(m["u"], allow):
            return m.group(0)
        hits.append({"type": "external_resource", "name": "auto_load"})
        return "[已移除外部资源]"

    for p in (_MD_IMAGE, _HTML_SRC, _MD_REF):
        text = p.sub(repl, text)
    return text, hits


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


def app(llm: bool = False, allow_hosts: list[str] | None = None):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    async def handle(request):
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

    return Starlette(routes=[Route("/v1/check", handle, methods=["POST"]),
                             Route("/healthz", lambda r: JSONResponse({"ok": True}))])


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
        else:
            x.add_argument("--direction", choices=["input", "output"], default="input")

    def go(a) -> int:
        hosts = a.allow_host or []
        if a.action == "serve":
            import uvicorn
            uvicorn.run(app(a.llm == "on", hosts), host="127.0.0.1", port=a.port, log_level="warning")
            return 0
        judge = judge_content if a.llm == "on" and a.direction == "input" else None
        r = check(sys.stdin.read(), a.direction, hosts, judge)
        print(json.dumps({"action": r.action, "text": r.text, "data_level": r.data_level, "hits": r.hits}, ensure_ascii=False, indent=2))
        return 2 if r.action == "block" else 0
    p.set_defaults(fn=go)
