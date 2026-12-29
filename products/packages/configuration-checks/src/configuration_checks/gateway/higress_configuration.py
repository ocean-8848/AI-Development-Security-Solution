"""K29 the plugins of a Higress gateway: authentication, content guard, logs, MCP servers and the model proxy."""
from __future__ import annotations

import re

from inspection_runtime.finding_output import HIGH, LOW, MED, Found, line_of
from configuration_checks.model_upstreams import upstream

# Each trap was read in the Higress source (main, 2026-12): plugins/wasm-go/extensions/{ai-security-guard,ai-statistics,ext-auth,mcp-server},
# plugins/wasm-go/pkg/mcp/server, plugins/wasm-cpp/common/route_rule_matcher.h and api/extensions/v1alpha1/wasmplugin.proto.
AUTH = {"key-auth", "basic-auth", "hmac-auth", "hmac-auth-apisix", "jwt-auth", "oauth", "oidc", "ext-auth", "opa"}
BARS = {"contentModerationLevelBar": "max", "promptAttackLevelBar": "max", "sensitiveDataLevelBar": "s4"}
BODY_KEYS = {"question", "answer", "messages", "system", "reasoning", "tool_calls"}
BODY_SOURCES = {"request_body", "response_body", "response_streaming_body"}
SECRET_KEYS = re.compile(r"(?i)^(api_?tokens?|access_?key|secret_?key|security_?token|aws(Access|Secret)Key|credentials?|password|client_?secret)$")


def _plugin(d: dict) -> str:
    """The name of the plugin in the image, because the name of the object is free: …/plugins/ai-proxy:1.0.0 → ai-proxy."""
    spec = d.get("spec") or {}
    last = str(spec.get("url") or "").partition("@")[0].rstrip("/").rsplit("/", 1)[-1]
    return re.sub(r"\.wasm$", "", last.partition(":")[0]).replace("_", "-") or str(spec.get("pluginName") or "")


def _configs(spec: dict) -> list[tuple[str, dict]]:
    """(where, config) for each configuration in use. A rule does not inherit from the default configuration."""
    out = [] if spec.get("defaultConfigDisable") or not spec.get("defaultConfig") else [("defaultConfig", spec["defaultConfig"])]
    for n, r in enumerate(spec.get("matchRules") or []):
        if not r.get("configDisable") and r.get("config"):
            target = next((x for k in ("ingress", "domain", "service") for x in r.get(k) or []), "")
            out.append((f"matchRules[{n}] {target}".strip(), r["config"]))
    return out


def _secrets(node, path: str = ""):
    if isinstance(node, dict):
        for k, v in node.items():
            values = v if isinstance(v, list) else [v]
            if SECRET_KEYS.match(str(k)) and any(isinstance(x, str) and x and "${" not in x for x in values):
                yield f"{path}{k}"
            else:
                yield from _secrets(v, f"{path}{k}.")
    elif isinstance(node, list):
        for x in node:
            yield from _secrets(x, path)


def higress(plugins: list[tuple[dict, str, str]], approved: list[str]) -> tuple[Found, list[str]]:
    """plugins: (WasmPlugin, file, text). They are read together, because the proxy and the authentication are different objects."""
    f, notes, proxy, auth = Found(), [], None, False
    for d, file, text in plugins:
        spec, name = d.get("spec") or {}, str((d.get("metadata") or {}).get("name"))
        kind, configs = _plugin(d), _configs(spec)
        ln = line_of(text, f"name: {name}")
        add = lambda r, sev, title, ev, c: f.add(r, sev, title, file, f"{name}: {ev}", c, ln)
        if str(spec.get("failStrategy")) == "FAIL_OPEN" and (kind in AUTH or kind in ("ai-security-guard", "qwen3guard", "ai-data-masking", "ai-quota", "ai-token-ratelimit")):
            add("G040", HIGH if kind in AUTH else MED, f"{kind} 插件加载失败或崩溃时放行", "failStrategy: FAIL_OPEN", "CLD-35" if kind in AUTH else "CLD-39")
        if spec.get("url") and "@sha256:" not in spec["url"] and not spec.get("sha256") and not spec["url"].startswith("file://"):
            add("G041", LOW, "插件镜像没有锁定哈希", spec["url"], "CLD-35")
        for where, c in configs:
            for key in dict.fromkeys(_secrets(c)):
                add("G003", HIGH, "密钥写在插件配置中", f"{where} {key}", "CLD-36")
            if kind == "ai-proxy":
                for p in [c.get("provider"), *(c.get("providers") or [])]:
                    if url := (p or {}).get("openaiCustomUrl"):
                        upstream(f, url if "://" in url else f"https://{url}", file, f"{name} {where}", approved, ln)
            elif kind == "ai-security-guard":
                _security_guard(add, where, c)
            elif kind == "ai-statistics":
                body = [str(a.get("key")) for a in c.get("attributes") or [] if a.get("apply_to_log") and (a.get("value_source") in BODY_SOURCES or not a.get("value_source") and a.get("key") in BODY_KEYS)]
                if c.get("use_default_attributes"):
                    add("G006", HIGH, "把提示词和回答写进日志", f"{where} use_default_attributes: true", "CLD-37")
                elif body:
                    add("G006", HIGH, "可能把提示词或回答写进日志", f"{where} attributes: {'、'.join(body)}", "CLD-37")
            elif kind == "ext-auth" and c.get("failure_mode_allow"):
                add("G044", HIGH, "鉴权服务出错时放行", f"{where} failure_mode_allow: true", "CLD-35")
            elif kind == "mcp-server":
                _mcp_server(add, where, c)
        if kind == "ai-proxy" and configs:
            proxy = proxy or (file, name, ln)
        if kind in AUTH and configs:
            auth = True
            if any(c.get("global_auth") is False for _, c in configs):
                add("G045", MED, "没有单独配置认证的路由不需要凭证。确认每条模型路由都在 matchRules 中", "global_auth: false", "CLD-35")
        if kind in ("ai-security-guard", "qwen3guard"):
            notes.append(f"{name}：{kind} 的检测服务出错或超时时，请求会放行，配置中没有开关。要监控它的可用性")
    if proxy and not auth:
        f.add("G046", MED, "有模型代理，但没有找到认证插件", proxy[0], f"{proxy[1]}: 确认认证在别的文件或控制台中", "CLD-35", proxy[2])
    return f, notes


def _security_guard(add, where: str, c: dict) -> None:
    if off := [k for k in ("checkRequest", "checkResponse") if c.get(k) is not True]:
        add("G042", HIGH if len(off) == 2 else MED, "内容护栏" + ("完全没有打开" if len(off) == 2 else "只检查一个方向"), f"{where} {'、'.join(off)} 不是 true（默认关闭）", "CLD-39")
    if str(c.get("action", "TextModerationPlus")).startswith("MultiModalGuard"):
        loose = [k for k, never in BARS.items() if str(c.get(k, never)).lower() == never]
        if loose:
            add("G043", MED, "这些阈值只检测，不拦截", f"{where} {'、'.join(loose)}（默认值就是 max 和 S4）", "CLD-39")
    elif str(c.get("riskLevelBar", "high")).lower() == "max":
        add("G043", MED, "这个阈值只检测，不拦截", f"{where} riskLevelBar: max", "CLD-39")
    if c.get("requestContentJsonPath", "messages.@reverse.0.content") == "messages.@reverse.0.content":
        add("G047", LOW, "只检查最后一条消息：前面的消息和工具结果不检查", f"{where} requestContentJsonPath", "CLD-39")


def _mcp_server(add, where: str, c: dict) -> None:
    server, tools = c.get("server") or {}, c.get("tools") or []
    if server and "allowTools" not in c and not tools:  # with `tools`, each tool is already named one by one
        add("G048", MED, "没有 allowTools：这个 MCP Server 的全部工具都对外开放，包括以后新增的", f"{where} server: {server.get('name')}", "CLD-39")
    if server.get("passthroughAuthHeader"):
        add("G048", MED, "把用户的 Authorization 原样转给后端", f"{where} passthroughAuthHeader: true", "CLD-39")
    if unsafe := [str(t.get("name")) for t in tools if (t.get("requestTemplate") or {}).get("allowUnsafePathArgs")]:
        add("G048", HIGH, "工具参数不经转义就拼进路径，可以访问别的接口", f"{where} allowUnsafePathArgs: {'、'.join(unsafe)}", "CLD-39")
