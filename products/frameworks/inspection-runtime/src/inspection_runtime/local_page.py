"""Pages for one person on this computer. The server listens on 127.0.0.1, needs a token, and checks the Host header, so a web page in the browser cannot read it through DNS rebinding."""
from __future__ import annotations

import hmac
import secrets
from collections.abc import Callable


def app(token: str, port: int, pages: dict[str, Callable]):
    """`pages`: path → function that gets the query and returns HTML. Without a page of its own, `/` leads to the first one."""
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
    from starlette.routing import Route

    async def show(request):
        if request.headers.get("host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return PlainTextResponse("Host 无效", 421)
        if hmac.compare_digest(request.query_params.get("token", "").encode(), token.encode()):
            r = RedirectResponse(request.url.path, 303)
            r.set_cookie("adss", token, httponly=True, samesite="strict")
            return r
        if not hmac.compare_digest(request.cookies.get("adss", "").encode(), token.encode()):
            return PlainTextResponse("需要启动时显示的地址", 401)
        if request.url.path not in pages:
            return RedirectResponse(next(iter(pages)), 303)
        body = await run_in_threadpool(pages[request.url.path], request.query_params)
        return HTMLResponse(body,
                            headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                                     "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})
    return Starlette(routes=[Route(p, show) for p in {"/": None, **pages}])


def serve(port: int, pages: dict[str, Callable], path: str) -> int:
    import uvicorn
    token = secrets.token_urlsafe(24)
    print(f"打开 http://127.0.0.1:{port}{path}?token={token}", flush=True)
    uvicorn.run(app(token, port, pages), host="127.0.0.1", port=port, log_level="warning")
    return 0
