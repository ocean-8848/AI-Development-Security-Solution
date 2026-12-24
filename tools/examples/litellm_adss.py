"""LiteLLM 旁路插件：把每次对话的请求和回答送到 ADSS，员工的客户端不需要改动。只观察，不拦截。

1. 把本文件放在 LiteLLM 的 config.yaml 旁边，并在其中写：
     litellm_settings: {callbacks: litellm_adss.tap}
2. 启动接入服务：ADSS_INGEST_TOKEN=<至少 16 个字符> uv run adss intent serve examples/norms.yaml
3. 给 LiteLLM 设置同一个 ADSS_INGEST_TOKEN；服务不在本机时，用 ADSS_INGEST_URL 写 https 地址。

启用前先告知员工（USE-17）。turn_off_message_logging 打开时，LiteLLM 会移除正文，插件收不到可用的内容。
"""
import base64
import json
import logging
import os

import httpx
from litellm.integrations.custom_logger import CustomLogger

KEEP = ("id", "call_type", "status", "startTime", "session_id", "messages", "response")
KEEP_META = ("user_api_key_user_id", "user_api_key_hash", "user_api_key_alias")
SESSION = ("x-claude-code-session-id", "x-session-id", "session_id", "session-id")


def plain(rid):
    """The number the provider gave an answer. LiteLLM encrypts it anew each time, so the logged one and the one a client sends back differ."""
    if not isinstance(rid, str) or not rid.startswith("resp_"):
        return ""
    try:
        from litellm.proxy.hooks.responses_id_security import decrypted_response_id
        rid = decrypted_response_id(rid)
    except Exception:  # another version of LiteLLM: such a session is split in two, nothing else is lost
        pass
    try:
        inner = base64.b64decode(rid.removeprefix("resp_"), validate=True).decode()
    except ValueError:
        return rid
    return inner.rpartition("response_id:")[2] if inner.startswith("litellm:") else rid


class Tap(CustomLogger):
    def __init__(self):
        super().__init__()
        self.url = os.environ.get("ADSS_INGEST_URL", "http://127.0.0.1:8796/v1/ingest")
        self.client = httpx.AsyncClient(timeout=5, headers={"Authorization": f"Bearer {os.environ.get('ADSS_INGEST_TOKEN', '')}"})

    async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
        std = kwargs.get("standard_logging_object")
        if not std:
            return
        # The standard payload drops headers without x- and the number of the previous answer. Both are needed to join sessions.
        raw = (kwargs.get("litellm_params") or {}).get("proxy_server_request") or {}
        headers = {str(k).lower(): v for k, v in (raw.get("headers") or {}).items()}
        rec = {k: std.get(k) for k in KEEP}
        rec["metadata"] = {k: (std.get("metadata") or {}).get(k) for k in KEEP_META}
        rec["adss"] = {"session": next((headers[h] for h in SESSION if headers.get(h)), ""),
                       "previous_response_id": plain((raw.get("body") or {}).get("previous_response_id")),
                       "response_id": plain((std.get("response") or {}).get("id")) if isinstance(std.get("response"), dict) else ""}
        try:
            r = await self.client.post(self.url, content=json.dumps(rec, default=str), headers={"Content-Type": "application/json"})
            if r.status_code != 200:
                logging.getLogger("adss").warning("ADSS 没有收下记录：%s", r.status_code)
        except httpx.HTTPError as e:  # the conversation goes on without it; the gap shows in the log and in UC-12
            logging.getLogger("adss").warning("ADSS 无法连接：%s", type(e).__name__)


tap = Tap()
