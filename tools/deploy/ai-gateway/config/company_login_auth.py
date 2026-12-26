"""LiteLLM 的自定义认证：只接受员工用公司账号登录后得到的短期令牌。LiteLLM 从 litellm.yaml 的 custom_auth 找到它。

The decision is not made here. The service `nonhuman-identity company-login serve` in the same network space checks signature, issuer, audience, end and the person at every request;
LiteLLM never sees the directory of people. Interface: docs.litellm.ai/docs/proxy/custom_auth and litellm/proxy/auth/user_api_key_auth.py of 1.115.1, read on 2026-12-27.
A ProxyException is a refusal in every mode of LiteLLM. Another exception would be a fall back to virtual keys in `mode: auto`, so none may leave this function.
"""
import os

import httpx
from litellm.proxy._types import ProxyException, UserAPIKeyAuth


def _no(message: str, code: int) -> ProxyException:
    return ProxyException(message=message, type="authentication_error", param="api_key", code=code)


async def employee(request, api_key: str) -> UserAPIKeyAuth:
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
    # The name of the person takes the place of the key: LiteLLM counts requests by it, and the count goes on when the person gets the next token.
    return UserAPIKeyAuth(api_key=f"company-login-{user}", user_id=user, user_role="internal_user", allowed_routes=["llm_api_routes"], rpm_limit=int(os.environ.get("GATEWAY_RPM_PER_PERSON", "60")))
