"""LiteLLM 的自定义认证：只接受员工用公司账号登录后得到的短期令牌，并在 LiteLLM 使用请求之前，把整个请求交给内容护栏检查。LiteLLM 从 litellm.yaml 的 custom_auth 找到它。

No decision is made here. The service `nonhuman-identity company-login serve` in the same network space checks signature, issuer, audience, end and the person at every request;
LiteLLM never sees the directory of people. `content-protection gateway-guardrails serve` judges the body.
Interface: docs.litellm.ai/docs/proxy/custom_auth, and litellm/proxy/auth/user_api_key_auth.py and litellm/proxy/common_utils/http_parsing_utils.py of 1.115.1, read on 2026-12-27.
A ProxyException is a refusal in every mode of LiteLLM. Another exception would be a fall back to virtual keys in `mode: auto`, so none may leave this function.
"""
import json
import os

import httpx
from litellm.proxy._types import ProxyException, UserAPIKeyAuth
from litellm.proxy.common_utils.http_parsing_utils import read_request_body


# The proxy in front already lets only these through. This is the second barrier, for the day when the Caddyfile has a mistake: the other interfaces of LiteLLM for models,
# /anthropic/* for example, send the request to the provider with the key of the gateway and ask no guardrail.
OPEN = ("/v1/messages", "/v1/chat/completions", "/v1/models")


def _no(message: str, code: int, param: str = "api_key") -> ProxyException:
    return ProxyException(message=message, type="authentication_error" if param == "api_key" else "invalid_request_error", param=param, code=code)


async def employee(request, api_key: str) -> UserAPIKeyAuth:
    # `path` of the scope is what LiteLLM chooses the interface by. Compared as a whole: allowed_routes below also grants everything under a route, such as /v1/messages/count_tokens
    scope = getattr(request, "scope", None)
    path = scope.get("path") if isinstance(scope, dict) else None
    if path not in OPEN:
        raise _no("网关没有开放这个接口", 404)
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=10) as c:
            r = await c.post(os.environ.get("GATEWAY_LOGIN_URL", "http://127.0.0.1:8795/check"), json={"token": api_key or ""})
        said = r.json()
        user = said.get("user") if r.status_code == 200 else None
        why = str(said.get("reason") or "令牌无效") if r.status_code in (400, 401, 413) else ""
    except Exception:  # noqa: BLE001  whatever went wrong, nobody vouched for this token
        user, why = None, ""
    if why:
        raise _no(f"{why}。重新登录：nonhuman-identity company-login token …", 401)
    if not isinstance(user, str) or not user:
        raise _no("现在不能核对令牌，请稍后再试", 503)
    if path != "/v1/models":
        await _checked(request, path)
    # The name of the person takes the place of the key: LiteLLM counts requests by it, and the count goes on when the person gets the next token.
    return UserAPIKeyAuth(api_key=f"company-login-{user}", user_id=user, user_role="internal_user", allowed_routes=list(OPEN), rpm_limit=int(os.environ.get("GATEWAY_RPM_PER_PERSON", "60")))


async def _checked(request, path: str) -> None:
    """The guardrail entry in litellm.yaml gets only the parts of a request that LiteLLM picks out, and the provider gets the rest too. So the whole request is asked about here.

    LiteLLM reads the body once with this function and keeps the result, so the interface works with what was checked, also when the bytes could be read in two ways."""
    try:
        body = await read_request_body(request)
        headers = [[k.lower(), v] for k, v in request.headers.items() if k.lower().startswith("anthropic-")]  # LiteLLM sends these on
        content = json.dumps({"path": path, "headers": headers, "body": body}, ensure_ascii=False, allow_nan=False).encode()
    except ProxyException:
        raise
    except Exception:  # noqa: BLE001  half a body, or one that is not JSON
        raise _no("无法读取请求内容，所以没有发出", 400, "request_body") from None
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=30) as c:
            r = await c.post(os.environ.get("GATEWAY_BODY_CHECK_URL", "http://127.0.0.1:8798/litellm/request-body"), content=content,
                             headers={"Authorization": f"Bearer {os.environ['GATEWAY_GUARDRAILS_TOKEN']}", "Content-Type": "application/json"})
        said = r.json() if r.status_code == 200 else {}
        action, why = said.get("action"), str(said.get("blocked_reason") or "护栏没有放行这个请求")
    except Exception:  # noqa: BLE001  nobody looked at this request
        action, why = None, ""
    if action == "BLOCKED":
        raise _no(why, 400, "request_body")
    if action != "NONE":
        raise _no("内容护栏现在不能检查，请稍后再试", 503, "request_body")
