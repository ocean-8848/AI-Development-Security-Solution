"""K08 guardrail as a command and as a local HTTP service. The judgement itself is in content_inspection."""
from __future__ import annotations

import json
import sys

from security_policies.content_inspection import check, local_hosts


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
            from inspection_runtime.state_store import emit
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
                from security_policies.model_review import judge_content as judge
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


def arguments(p) -> None:
    from inspection_runtime.cli_support import llm_option
    from security_policies.model_review import judge_content
    s = p.add_subparsers(dest="action", required=True)
    for n in ("check", "serve"):
        x = s.add_parser(n)
        x.add_argument("--allow-host", action="append", help="这个域名的图片可以保留；*.example.com 表示全部子域名")
        llm_option(x, "off")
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
        if sys.stdin.isatty():
            print("从标准输入读取要检查的内容，按 Ctrl-D 结束", file=sys.stderr)
        text = sys.stdin.read()
        if not text.strip():
            raise ValueError("标准输入是空的，没有内容可检查，不能回答允许或拒绝。传入内容的办法：content-protection guard check < 文件，或 echo '要检查的内容' | content-protection guard check")
        r = check(text, a.direction, hosts, judge)
        print(json.dumps({"action": r.action, "text": r.text, "data_level": r.data_level, "hits": r.hits}, ensure_ascii=False, indent=2))
        return 2 if r.action == "block" else 0
    p.set_defaults(fn=go)
