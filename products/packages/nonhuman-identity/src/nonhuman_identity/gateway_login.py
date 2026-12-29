"""K12 the login of a person for the AI gateway: get a short-lived token from the company provider, and say to the gateway whose token it is.

The token is the ID token that the provider issues for one public client, the same way kubectl does it. Nothing here signs anything, so there is no key that could be stolen or
that somebody has to rotate, and an account that the provider closed gets no new token. The gateway asks at every request: a person who left is out at once, not when the token ends.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from urllib.parse import parse_qs, urlencode, urlsplit

from execution_control import stop_reasons
from inspection_runtime.data_types import printable
from inspection_runtime.state_store import db, emit
from . import company_login
from .company_login import CannotCheck, OidcError

PORT = 18400          # of the browser's way back. Fixed, because some providers compare the whole address
SERVICE_PORT = 8795
WAIT = 300
MAX_BODY = 32_768
STOPPED = "gateway_user"  # the kind under which `model-gateway gateway-key block …` stops a person


def gateway_user(token) -> dict:
    """The person behind a token for the AI gateway, or a refusal."""
    who = company_login.gateway_user(token)
    with db():
        stopped = stop_reasons.reasons(STOPPED, who["id"])
    if stopped:
        why = f"{who['id']} 的网关密钥已由安全人员停用"
        emit("company_login_denied", "identity", issuer=company_login.issuer_of(token), subject=who["id"], reason=why)
        raise OidcError(why)
    return who


# ---------- the command of the employee ----------

class _Quiet(BaseHTTPRequestHandler):
    timeout = 10  # a browser opens connections that it never uses

    def log_message(self, *a) -> None:  # the default writes the address with the code, or nothing useful
        pass

    def answer(self, code: int, body: bytes, kind: str) -> None:
        self.send_response(code)
        for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer")):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


class _Local(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def server_bind(self) -> None:
        """Without the step of `HTTPServer` that looks up the name of the address: it can wait half a minute for a name server, and nothing here uses the name."""
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def _callback(state: str, got: dict, done: threading.Event):
    class Back(_Quiet):
        def do_GET(self) -> None:
            url = urlsplit(self.path)
            if url.path != "/callback":
                return self.answer(404, b"", "text/plain")
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            # Any page in the browser can call this address. Only the answer to our own question ends the login
            if not secrets.compare_digest(q.get("state", "").encode(), state.encode()) or not (q.get("code") or q.get("error")):
                return self.answer(400, "这不是本次登录的回答".encode(), "text/plain; charset=utf-8")
            if not done.is_set():
                got.update(q)
            self.answer(200, "登录的回答已收到，可以关闭本页，回到终端".encode(), "text/plain; charset=utf-8")
            done.set()
    return Back


def obtain(issuer: str, client_id: str, scopes: tuple = ("openid", "groups"), port: int = PORT, show: Callable[[str], object] | None = None, wait: float = WAIT) -> tuple[str, float]:
    """Let the person log in with the browser: (token, its end). `show` gets the address of the login page. Code flow with PKCE and an address on this computer (RFC 8252)."""
    src = company_login.public_source(issuer)
    url = company_login.Provider(src).endpoint("authorization_endpoint")
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    got, done = {}, threading.Event()
    try:
        server = _Local(("127.0.0.1", port), _callback(state, got, done))
    except OSError as e:
        raise OidcError(f"端口 {port} 被占用，用 --port 换一个，并在身份提供方登记这个回调地址") from e
    back = f"http://127.0.0.1:{port}/callback"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": back, "scope": " ".join(scopes), "state": state, "nonce": nonce,
                       "code_challenge": challenge, "code_challenge_method": "S256"})
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    try:
        (show or webbrowser.open)(f"{url}{'&' if '?' in url else '?'}{query}")
        if not done.wait(wait):
            raise OidcError(f"{int(wait)} 秒内没有完成登录")
    finally:
        server.shutdown()
        server.server_close()
    if not (code := got.get("code")):
        raise OidcError(f"身份提供方拒绝了登录：{printable(got['error'], 80)}")
    return company_login.redeem(src, client_id, nonce, {"grant_type": "authorization_code", "code": code, "redirect_uri": back, "code_verifier": verifier})


# ---------- the service beside LiteLLM ----------

class _Check(_Quiet):
    def reply(self, code: int, **body) -> None:
        self.answer(code, json.dumps(body, ensure_ascii=False).encode(), "application/json")

    def do_GET(self) -> None:
        self.reply(200 if self.path == "/healthz" else 404)

    def do_POST(self) -> None:
        if self.path != "/check":
            return self.reply(404)
        try:
            size = int(self.headers.get("Content-Length", ""))
            if not 0 <= size <= MAX_BODY:
                return self.reply(413, reason="令牌太长")
            token = json.loads(self.rfile.read(size))["token"]
        except (ValueError, KeyError, TypeError, RecursionError):
            return self.reply(400, reason="请求无效")
        try:
            self.reply(200, user=gateway_user(token)["id"])
        except Exception as e:  # a directory that cannot be read has not said yes
            if isinstance(e, OidcError) and not isinstance(e, CannotCheck):
                return self.reply(401, reason=str(e))
            # The caller may be anybody. What is broken, and where the file is, stands only in the log
            emit("company_login_denied", "identity", issuer="", subject="", reason=str(e) if isinstance(e, CannotCheck) else type(e).__name__)
            self.reply(503, reason="现在不能核对令牌")


def service(port: int = SERVICE_PORT) -> ThreadingHTTPServer:
    """POST /check {"token": …} says whose token it is. Only for programs on this computer: it has no login of its own, and whoever asks already holds the token."""
    return _Local(("127.0.0.1", port), _Check)


# ---------- commands, under `company-login` ----------

def _open_browser(url: str) -> None:
    """The browser gets our standard error as its standard output. Else `$(… token …)` waits until the person closes the browser, and reads what the browser prints as a part of the token."""
    sys.stdout.flush()
    ours = os.dup(1)
    try:
        os.dup2(2, 1)
        webbrowser.open(url)
    finally:
        os.dup2(ours, 1)
        os.close(ours)


def add_commands(s) -> None:
    x = s.add_parser("token", help="用公司账号登录，取得 AI 网关的短期令牌。标准输出只有令牌")
    x.add_argument("--issuer", required=True, help="公司的身份提供方，例如 https://login.corp.example/realms/staff")
    x.add_argument("--client-id", required=True, help="在身份提供方为 AI 网关登记的公开客户端")
    x.add_argument("--scope", action="append", help="默认是 openid 和 groups")
    x.add_argument("--port", type=int, default=PORT, help="浏览器回到本机的端口。回调地址是 http://127.0.0.1:<端口>/callback")
    x = s.add_parser("serve", help="AI 网关旁边的本机服务：核对员工的令牌，只监听 127.0.0.1")
    x.add_argument("--port", type=int, default=SERVICE_PORT)


def run(a) -> int:
    if a.action == "serve":
        if not company_login.load().gateway:
            raise OidcError("没有配置 AI 网关的登录：login.gateway")
        service(a.port).serve_forever()
        return 0

    def show(url: str) -> None:
        print(f"在浏览器中登录。没有自动打开时，在本机打开：\n{url}", file=sys.stderr)
        _open_browser(url)
    token, end = obtain(a.issuer, a.client_id, tuple(a.scope or ("openid", "groups")), a.port, show)
    print(token)
    print(f"令牌在 {max(0, int((end - time.time()) / 60))} 分钟后到期，到期后重新运行本命令", file=sys.stderr)
    return 0
