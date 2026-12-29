"""Model access: which model, which endpoint, and one call to it: an OpenAI-compatible endpoint, the Anthropic API or the claude command. It knows nothing about the content; model_review.py does."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from .state_store import emit

T = TypeVar("T", bound=BaseModel)


class JudgeUnavailable(RuntimeError):
    pass


# Read at every call, not when the module loads: a wrong value stops the calls to a model, not the other commands.

def own_model() -> str:
    """The model for the Anthropic API and for the claude command. An OpenAI-compatible endpoint uses models()."""
    return os.environ.get("ADSS_LLM_MODEL", "claude-opus-5-5")


def timeout() -> float:
    raw = os.environ.get("ADSS_LLM_TIMEOUT", "90")
    try:
        return float(raw)
    except ValueError:
        raise JudgeUnavailable(f"ADSS_LLM_TIMEOUT 不是数字：{raw[:40]}") from None


def base_url() -> str:
    return os.environ.get("ADSS_LLM_BASE_URL", "").rstrip("/")


def models() -> list[str]:
    """Models on the OpenAI-compatible endpoint, best first."""
    return [m.strip() for m in os.environ.get("ADSS_LLM_MODELS", "").split(",") if m.strip()]


def chat(messages: list[dict], model: str, schema: type[BaseModel] | None = None, max_tokens: int = 6000,
         component: str = "llm", **extra) -> tuple[str, dict]:
    """One call to the OpenAI-compatible endpoint. Returns (text, usage). Writes one model_call event.
    What goes in here goes out as it is: model_review.ask() and judge() remove secrets and personal data first."""
    import httpx2

    if not base_url():
        raise JudgeUnavailable("没有设置 ADSS_LLM_BASE_URL")
    body = {"model": model, "messages": messages, "max_tokens": max_tokens, **extra}
    if schema:
        body["response_format"] = {"type": "json_schema", "json_schema": {"name": schema.__name__, "schema": schema.model_json_schema()}}
    limit, headers = timeout(), {"Authorization": f"Bearer {k}"} if (k := os.environ.get("ADSS_LLM_API_KEY")) else {}
    start, status, usage = time.time(), "error", {}
    try:
        r = httpx2.post(f"{base_url()}/chat/completions", json=body, headers=headers, timeout=limit)
        status = str(r.status_code)
        if r.status_code != 200:
            raise JudgeUnavailable(f"{model} 返回 {r.status_code}")
        data = r.json()
        usage = data.get("usage") or {}
        text = data["choices"][0]["message"].get("content")
        if not text:
            raise JudgeUnavailable(f"{model} 没有返回内容（{data['choices'][0].get('finish_reason')}）")
        return text, usage
    except (httpx2.HTTPError, ValueError, KeyError, IndexError, TypeError, AttributeError) as e:
        raise JudgeUnavailable(f"{model} 调用失败：{type(e).__name__}") from e
    finally:
        emit("model_call", component, model=model, status=status, latency_ms=round((time.time() - start) * 1000),
             tokens_in=usage.get("prompt_tokens", 0), tokens_out=usage.get("completion_tokens", 0))


def parsed(text: str, schema: type[T]) -> T:
    """Accept a fenced or surrounded JSON object, then validate it."""
    start, end = text.find("{"), text.rfind("}")
    return schema.model_validate_json(text[start:end + 1] if 0 <= start < end else text)


def anthropic_api(system: str, content: str, schema: type[T]) -> T:
    import anthropic
    try:
        client = anthropic.Anthropic(timeout=timeout(), max_retries=1)
        r = client.beta.messages.parse(
            model=own_model(), max_tokens=8000, system=system,
            messages=[{"role": "user", "content": content}],
            output_format=schema, output_config={"effort": "low"},
            betas=["server-side-fallback-2026-07-01"], fallbacks="default",
        )
    except anthropic.AuthenticationError as e:
        raise JudgeUnavailable("API 凭证无效或已过期") from e
    except anthropic.RateLimitError as e:
        raise JudgeUnavailable("API 限流") from e
    except anthropic.APIStatusError as e:
        raise JudgeUnavailable(f"API 返回 {e.status_code}") from e
    except anthropic.APIConnectionError as e:
        raise JudgeUnavailable("无法连接 API") from e
    except (anthropic.AnthropicError, ValidationError, TypeError) as e:
        raise JudgeUnavailable(f"API 不可用：{type(e).__name__}") from e
    if r.stop_reason != "end_turn" or r.parsed_output is None:
        raise JudgeUnavailable(f"模型未给出裁决（{r.stop_reason}）")
    return r.parsed_output


def claude_command(system: str, content: str, schema: type[T]) -> T:
    """Use the Claude Code login. No tools, MCP servers, hooks, skills or project settings; empty directory."""
    exe = shutil.which("claude")
    if not exe:
        raise JudgeUnavailable("未安装 claude 命令")
    env = {k: v for k, v in os.environ.items() if k != "CLAUDECODE" and not k.startswith("CLAUDE_PLUGIN")}
    cmd = [exe, "-p", "--model", own_model(), "--tools", "", "--strict-mcp-config", "--setting-sources", "user",
           "--settings", '{"disableAllHooks": true}', "--disable-slash-commands", "--no-session-persistence",
           "--system-prompt", system, "--output-format", "json",
           "--json-schema", json.dumps(schema.model_json_schema())]
    with tempfile.TemporaryDirectory() as cwd:
        try:
            p = subprocess.run(cmd, input=content, capture_output=True, text=True, timeout=timeout(), cwd=cwd, env=env)
        except (subprocess.TimeoutExpired, OSError) as e:
            raise JudgeUnavailable(f"claude 命令失败：{type(e).__name__}") from e
    try:
        out = json.loads(p.stdout)
        return schema.model_validate(out["structured_output"])
    except (ValueError, KeyError, TypeError, ValidationError) as e:
        raise JudgeUnavailable(f"claude 命令没有返回有效裁决（退出码 {p.returncode}）") from e
