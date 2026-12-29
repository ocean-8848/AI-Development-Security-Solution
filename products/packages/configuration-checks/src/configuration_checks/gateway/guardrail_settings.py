"""K29 does a guardrail in a LiteLLM configuration stop a request, or does it only look like it?"""
from __future__ import annotations

import re

from inspection_runtime.finding_output import LOW, MED, Found, line_of
from configuration_checks.model_upstreams import bare

# Names and defaults were read in litellm 1.115.1 (litellm/types/guardrails.py, litellm/proxy/guardrails/guardrail_hooks/).
# A detector that reports but does not stop anything is easily taken for a protection. Some teams choose this, so a person decides (MEDIUM).
OPEN = {"unreachable_fallback": "fail_open", "fail_on_error": False, "fail_open": True, "fallback_on_error": "allow", "block_failures": False,
        "file_sanitization_fail_open": True}
OPEN_BY_DEFAULT = {"grayswan": {"fail_open": True}, "pillar": {"fallback_on_error": "allow"}}
WATCH = {"on_flagged": "monitor", "on_flagged_action": "monitor", "monitor_mode": True}
WATCH_BY_DEFAULT = {"pillar": {"on_flagged_action": "monitor"}}
STREAMS_FIRST = {"generic_guardrail_api", "crowdstrike_aidr", "noma_v2", "decision_model"}  # without the setting, tokens leave before the verdict; bedrock holds them


def _modes(mode) -> set[str]:
    """`mode` is a word, a list, or {default: …, tags: {tag: …}}."""
    if isinstance(mode, dict):
        return _modes(mode.get("default")) | {m for v in (mode.get("tags") or {}).values() for m in _modes(v)}
    return {str(m) for m in mode} if isinstance(mode, list) else {str(mode)} if mode else set()


def guardrails(d: dict, text: str, file: str) -> Found:
    """Does each configured LiteLLM guardrail stop a request, or does it only look like it?"""
    f, seen = Found(), set()
    items = [g for g in d.get("guardrails") or [] if isinstance(g, dict)]
    for g in items:
        own = g.get("litellm_params") or {}
        p = {k: v for k, v in own.items() if v is not None} | {k: v for k, v in (own.get("optional_params") or {}).items() if v is not None}
        name, kind, ln = str(g.get("guardrail_name")), str(p.get("guardrail")), line_of(text, str(g.get("guardrail_name")))
        modes = _modes(p.get("mode"))
        seen |= modes
        add = lambda r, sev, title, ev, c="CLD-39": f.add(r, sev, title, file, f"{name}: {ev}", c, ln)
        settled = lambda table, default: [f"{k}: {str(v).lower()}" + ("（默认值）" if k not in p else "") for k, v in table.items() if p.get(k, default.get(kind, {}).get(k)) == v]
        if ways := settled(OPEN, OPEN_BY_DEFAULT):
            add("G013", MED, "护栏出错时放行：护栏服务停止后，请求不经检查就通过", "、".join(ways))
        if ways := settled(WATCH, WATCH_BY_DEFAULT):
            add("G014", MED, "护栏只记录，不拦截", "、".join(ways))
        elif modes == {"logging_only"}:
            add("G014", MED, "护栏只记录，不拦截", "mode: logging_only")
        if "post_call" in modes and p.get("streaming_buffer_until_moderated") is not True and (kind in STREAMS_FIRST or p.get("streaming_buffer_until_moderated") is False):
            add("G015", MED, "流式回答先到达用户，再得到护栏的结论：被禁止的工具调用可能已经执行", "没有 streaming_buffer_until_moderated: true")
        elif "post_call" in modes and kind in STREAMS_FIRST and p.get("mask_response_content") is True:
            add("G015", MED, "mask_response_content 会关闭流式缓冲", "mask_response_content: true")
        if p.get("default_on") is not True:
            add("G016", MED, "护栏默认不运行：只有请求、密钥或团队点名时才运行", "没有 default_on: true")
        if re.match(r"http://(?!localhost\b|127\.|\[::1\]|[\w-]+(?:[:/]|$))", str(p.get("api_base") or "")):
            add("G017", MED, "发给护栏的内容没有加密", bare(p["api_base"]))
    if items and not seen & {"post_call", "during_call", "logging_only"}:
        f.add("G018", LOW, "没有护栏检查模型的回答和工具调用", file, "所有护栏的 mode 都没有 post_call", "CLD-39", line_of(text, "guardrails"))
    return f
