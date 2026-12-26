"""K29 check of a self-hosted model gateway: LiteLLM, One API, New API, Higress, Portkey and agentgateway configuration, and a live test that fits any OpenAI-compatible gateway."""
from __future__ import annotations

import re
import socket
import threading
from pathlib import Path

import yaml

from . import aivuln, modelgw, relayprobe
from .checks import CRIT, HIGH, LOW, MED, Found, conclude, files, line_of, read, service_line, yaml_docs
from .deploy import _env, _pod, kube_env, words

# As of 2026-12-07, from the advisories of the project. Update this table with the advisories, not from memory.
LITELLM_BAD = {(1, 82, 7), (1, 82, 8), (1, 107, 0)}          # malicious releases
LITELLM_MIN = (1, 108, 25)                                   # fix of GHSA-mr5r-2ffj-28wp; also above 1.83.7, 1.84.0, 1.100.4 and 1.103.10
WEAK = re.compile(r"^(sk-1234|sk-test|123456|password|admin|root|changeme|random_string|secret|test)\w{0,4}$", re.I)
# From 4.6 on, a Claude ID without a date is one fixed snapshot (platform.claude.com/docs/en/about-claude/models/model-ids-and-versions, 2026-12).
CLAUDE_FIXED = re.compile(r"claude-[a-z]+-(4-[6-9]|[5-9]|[1-9]\d)(-\d{1,2})?(-v1(:0)?)?$")
# Callbacks of litellm 1.115.1 that send no prompt to a log: numbers only, or a change of the tool call (integrations/).
NO_LOG = {"prometheus", "websearch_interception", "code_interpreter_interception"}
FAKE = re.compile(r"(?i)^(empty|none|null|na|n/a|no-?key.*|not-?needed|dummy.*|(my-)?fake.*|anything)$")      # for a local model that needs no key
OFFICIAL = ["openai.com", "anthropic.com", "googleapis.com", "amazonaws.com", "azure.com", "deepseek.com", "bigmodel.cn", "z.ai", "aliyuncs.com",
            "volces.com", "moonshot.cn", "minimaxi.com", "tencentcloudapi.com", "baidubce.com",
            "mistral.ai", "cohere.com", "groq.com", "x.ai", "siliconflow.cn"]


def bare(url: str) -> str:
    """An address without account, query and fragment: these can hold a secret."""
    return re.sub(r"//[^/@\s]*@", "//", re.split(r"[?#]", str(url))[0])


def _version(text: str) -> tuple | None:
    m = re.search(r"(?<![\d.])v?(\d+)\.(\d+)\.(\d+)", text)
    return tuple(map(int, m.groups())) if m else None


def _upstream(f: Found, url: str, file: str, where: str, approved: list[str], line: int) -> None:
    host = (re.match(r"https?://(?:[^/@\s]*@)?([^/:\s]+)", url) or [None, ""])[1].lower()
    if not host or host in ("localhost", "127.0.0.1") or "." not in host:
        return
    if url.startswith("http://"):
        f.add("G001", HIGH, "上游地址没有加密", file, f"{where}: {bare(url)}", "CLD-38", line)
    known = approved or OFFICIAL
    if not any(host == d or host.endswith("." + d) for d in known):
        f.add("G002", HIGH, "上游不在批准清单中，可能是转售的中转 API：它能看到并修改全部内容", file, f"{where}: {host}", "CLD-38", line)


def litellm(d: dict, text: str, file: str, approved: list[str]) -> Found:
    f, g, s = Found(), d.get("general_settings") or {}, d.get("litellm_settings") or {}
    for m in d.get("model_list") or []:
        p, n = m.get("litellm_params") or {}, str(m.get("model_name"))
        key = str(p.get("api_key") or "")
        ln = line_of(text, n)
        if key and not key.startswith("os.environ/") and not FAKE.search(key):
            f.add("G003", HIGH, "上游密钥写在配置文件中", file, n, "CLD-36", ln)
        if p.get("api_base"):
            _upstream(f, str(p["api_base"]), file, n, approved, ln)
        if "*" in n or "*" in str(p.get("model", "")):
            f.add("G004", MED, "通配模型：新模型不经批准就能使用", file, f"{n} → {p.get('model')}", "MDL-12", ln)
        elif str(p.get("model")).startswith("auto_router/"):
            continue                                         # a rule that selects other aliases of this list, not a model
        elif p.get("model") and not modelgw.pinned(str(p["model"])) and not CLAUDE_FIXED.search(str(p["model"])):
            f.add("G004", MED, "会漂移的别名：名称中没有日期或版本编号，提供方更换模型时没有通知", file, f"{n} → {p.get('model')}", "MDL-12", ln)
    mk = str(g.get("master_key") or "")
    if not mk:
        f.add("G005", HIGH, "配置文件没有 master_key。确认环境变量中已经设置，否则网关没有鉴权", file, "general_settings.master_key", "CLD-35")
    elif not mk.startswith("os.environ/"):
        f.add("G005", CRIT if WEAK.match(mk) else HIGH, "主密钥写在配置文件中" + ("，而且是示例值" if WEAK.match(mk) else ""), file, "master_key", "CLD-36",
              line_of(text, "master_key"))
    if g.get("store_prompts_in_spend_logs"):
        f.add("G006", HIGH, "把提示词和回答写进费用日志", file, "store_prompts_in_spend_logs: true", "CLD-37", line_of(text, "store_prompts"))
    if not g.get("maximum_spend_logs_retention_period"):
        f.add("G007", LOW, "费用日志没有保留期限，不会自动清理", file, "maximum_spend_logs_retention_period", "CLD-37")
    if not g.get("disable_env_credential_login"):
        f.add("G008", MED, "管理界面可以用主密钥或固定账号登录", file, "disable_env_credential_login 没有设为 true", "CLD-35")
    if g.get("allow_client_side_credentials"):
        f.add("G009", HIGH, "调用方可以自带上游地址和密钥，网关变成跳板", file, "allow_client_side_credentials: true", "CLD-39", line_of(text, "allow_client_side"))
    if s.get("user_url_validation") is False:
        f.add("G010", HIGH, "关闭了内网地址检查", file, "user_url_validation: false", "CLD-39", line_of(text, "user_url_validation"))
    cbs = [str(x) for k in ("callbacks", "success_callback", "failure_callback") for x in ([s[k]] if isinstance(s.get(k), str) else s.get(k) or [])]
    cbs = [x for x in dict.fromkeys(cbs) if x not in NO_LOG]
    if cbs and not s.get("turn_off_message_logging"):
        f.add("G011", HIGH, "把完整的提示词和回答发送给外部日志平台", file, "、".join(cbs), "CLD-37", line_of(text, "callback"))
    # litellm 1.115.1: proxy_server.py sets each of litellm_settings on the module; with set_verbose, is_debugging_on() prints the raw request (_logging.py, litellm_logging.py).
    if s.get("set_verbose") is True:
        f.add("G028", HIGH, "调试模式会把完整的请求写进日志", file, "set_verbose: true", "CLD-37", line_of(text, "set_verbose"))
    for e in g.get("pass_through_endpoints") or []:
        f.add("G012", HIGH if not e.get("auth") else MED, "透传接口绕过护栏" + ("，而且没有鉴权" if not e.get("auth") else ""), file,
              f"{e.get('path')} → {bare(e.get('target'))}", "CLD-39", line_of(text, str(e.get("path"))))
    f += guardrails(d, text, file)
    return f


# Names and defaults were read in litellm 1.115.1 (litellm/types/guardrails.py, litellm/proxy/guardrails/guardrail_hooks/).
# A detector that reports but does not stop anything is easily taken for a protection. Some teams choose this, so a person decides (MEDIUM).
OPEN = {"unreachable_fallback": "fail_open", "fail_on_error": False, "fail_open": True, "fallback_on_error": "allow", "block_failures": False,
        "file_sanitization_fail_open": True}
OPEN_BY_DEFAULT = {"grayswan": {"fail_open": True}, "pillar": {"fallback_on_error": "allow"}}
WATCH = {"on_flagged": "monitor", "on_flagged_action": "monitor", "monitor_mode": True}
WATCH_BY_DEFAULT = {"pillar": {"on_flagged_action": "monitor"}}
STREAMS_FIRST = {"generic_guardrail_api", "crowdstrike_aidr", "noma_v2", "decision_model"}     # without the setting, tokens leave before the verdict; bedrock holds them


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


# ---------- Higress ----------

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
                        _upstream(f, url if "://" in url else f"https://{url}", file, f"{name} {where}", approved, ln)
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
    if server and "allowTools" not in c and not tools:       # with `tools`, each tool is already named one by one
        add("G048", MED, "没有 allowTools：这个 MCP Server 的全部工具都对外开放，包括以后新增的", f"{where} server: {server.get('name')}", "CLD-39")
    if server.get("passthroughAuthHeader"):
        add("G048", MED, "把用户的 Authorization 原样转给后端", f"{where} passthroughAuthHeader: true", "CLD-39")
    if unsafe := [str(t.get("name")) for t in tools if (t.get("requestTemplate") or {}).get("allowUnsafePathArgs")]:
        add("G048", HIGH, "工具参数不经转义就拼进路径，可以访问别的接口", f"{where} allowUnsafePathArgs: {'、'.join(unsafe)}", "CLD-39")


# ---------- agentgateway ----------

def _walk(node, path: str = ""):
    """(path, mapping) for each mapping. The documents are bounded, see checks.yaml_docs."""
    if isinstance(node, dict):
        yield path, node
        for k, v in node.items():
            yield from _walk(v, f"{path}.{k}".strip("."))
    elif isinstance(node, list):
        for x in node:
            yield from _walk(x, path)


# From agentgateway.dev/docs/standalone (2026-12): llm.models[].params.apiKey, gateways/binds/routes, and an authentication policy with `mode`.
# "optional" lets a request without credentials pass, "permissive" never refuses. The pages disagree about the default, so a missing mode is not reported.
AGENT_AUTH = {"jwtAuth", "apiKey", "basicAuth", "mcpAuthentication", "extAuthz", "oidc"}


def is_agentgateway(d: dict) -> bool:
    if "apiVersion" in d or "services" in d:
        return False
    listeners = [x for k in ("binds", "gateways") for x in (d[k] if isinstance(d.get(k), list) else d[k].values() if isinstance(d.get(k), dict) else ())]
    models = d["llm"].get("models") if isinstance(d.get("llm"), dict) else None
    return any(isinstance(x, dict) and "port" in x for x in listeners) or isinstance(models, list) and any(isinstance(m, dict) and isinstance(m.get("params"), dict) and "provider" in m for m in models)


def agentgateway(d: dict, text: str, file: str) -> Found:
    f, auth = Found(), False
    for path, node in _walk(d):
        for k, v in node.items():
            policy = isinstance(v, dict) and k in AGENT_AUTH
            auth = auth or policy
            if policy and str(v.get("mode", "")).lower() in ("optional", "permissive"):
                f.add("G034", HIGH, "没有凭证的请求也会放行", file, f"{path}.{k} mode: {v['mode']}", "CLD-35", line_of(text, f"mode: {v['mode']}"))
            if isinstance(v, str) and v and not v.startswith("$") and (k == "apiKey" and path.endswith("params") or k == "key" and path.endswith(("backendAuth", "apiKey.keys"))):
                f.add("G003", HIGH, "密钥写在配置文件中", file, f"{path}.{k}", "CLD-36", line_of(text, v))
    if not auth:
        f.add("G035", MED, "没有找到认证策略：能连到端口的人都能使用", file, "没有 " + "、".join(sorted(AGENT_AUTH)), "CLD-35")
    return f


def running(d: dict, text: str):
    """(image, environment, command, name, line, all variables are in the file) for each container of a Compose file or a Kubernetes manifest."""
    if isinstance(d.get("services"), dict):
        for name, svc in d["services"].items():
            if isinstance(svc, dict):
                yield str(svc.get("image", "")).lower(), _env(svc), words(svc.get("entrypoint"), svc.get("command")), str(name), service_line(text, str(name)), not svc.get("env_file")
    elif d.get("apiVersion") or d.get("kind"):
        name = str((d.get("metadata") or {}).get("name"))
        for c in _pod(d)[0].get("containers") or []:
            yield str(c.get("image", "")).lower(), kube_env(c), words(c.get("command"), c.get("args")), f"{name}/{c.get('name')}", line_of(text, f"name: {name}"), not c.get("envFrom")


GATEWAY_IMAGE = re.compile(r"litellm|one-api|new-api|portkeyai/gateway")


def image(img: str, env: dict[str, str], file: str, name: str, ln: int, cmd: str = "", complete: bool = True) -> Found:
    f = Found()
    if "portkeyai/gateway" in img:
        # @portkey-ai/gateway 1.15.2, build/start-server.js: the console and /log/stream have no authentication and are on
        # unless --headless or one of these two variables is given; the image starts it without any of them.
        if complete and "--headless" not in cmd and "production" not in (env.get("NODE_ENV"), env.get("ENVIRONMENT")):
            f.add("G029", HIGH, "日志控制台没有鉴权：能连到端口的人都能看到请求和回答", file, f"{name}: 没有 --headless，也没有 NODE_ENV=production", "CLD-37", ln)
        # The same file: without this variable, a caller can send requests to localhost and host.docker.internal with x-portkey-custom-host.
        if complete and not env.get("TRUSTED_CUSTOM_HOSTS"):
            f.add("G033", MED, "调用方可以让网关请求它自己的主机", file, f"{name}: 没有设置 TRUSTED_CUSTOM_HOSTS", "CLD-39", ln)
    if "litellm" in img:
        v = _version(img.rsplit("/", 1)[-1])
        if v in LITELLM_BAD:
            f.add("G020", CRIT, "这个版本被植入恶意代码。隔离主机并更换全部密钥", file, img, "CLD-35", ln)
        elif v and v < LITELLM_MIN:
            f.add("G021", HIGH, f"低于 {'.'.join(map(str, LITELLM_MIN))}，有公开漏洞", file, img, "CLD-35", ln)
        elif not v and "@sha256:" not in img:
            f.add("G022", MED, "无法判断版本", file, img, "CLD-35", ln)
        # litellm 1.115.1: _logging.py, proxy_cli.py (--detailed_debug, DETAILED_DEBUG); debug prints the raw request
        if debug := [x for x, on in (("LITELLM_LOG", env.get("LITELLM_LOG", "").upper() == "DEBUG"), ("DETAILED_DEBUG", env.get("DETAILED_DEBUG", "").lower() in ("true", "1")), ("--detailed_debug", "--detailed_debug" in cmd)) if on]:
            f.add("G028", HIGH, "调试模式会把完整的请求写进日志", file, f"{name}: {'、'.join(debug)}", "CLD-37", ln)
        if complete and not env.get("LITELLM_SALT_KEY"):
            f.add("G023", MED, "没有设置 LITELLM_SALT_KEY：数据库中的上游密钥用主密钥加密", file, name, "CLD-36", ln)
        for k in ("NO_DOCS", "NO_OPENAPI"):
            if complete and str(env.get(k, "")).lower() != "true":
                f.add("G024", LOW, "接口文档对外公开", file, f"{name}: {k} 不是 True", "CLD-39", ln)
    if re.search(r"(one|new)-api", img):
        if "one-api" in img:
            f.add("G025", HIGH, "One API 首次启动会创建 root/123456。确认已经修改，并且没有暴露过", file, img, "CLD-35", ln)
        else:
            f.add("G025", MED, "New API 的初始化接口没有鉴权：先完成初始化，再开放网络。旧版的默认账号是 root/123456，确认已经修改", file, img, "CLD-35", ln)
        if complete and not env.get("SESSION_SECRET") or WEAK.match(env.get("SESSION_SECRET", "")):
            f.add("G026", HIGH, "SESSION_SECRET 没有设置或是示例值", file, name, "CLD-35", ln)
        for k in ("DEBUG", "ERROR_LOG_ENABLED"):
            if str(env.get(k, "")).lower() == "true":
                f.add("G006", HIGH if k == "DEBUG" else MED, "调试日志会记录请求内容", file, k, "CLD-37", ln)
    for k, v in env.items():
        if re.search(r"(?i)key|secret|password|token|dsn|conn", k) and (WEAK.match(v) or re.search(r":(123456|password|postgres|root)@", v)):
            f.add("G027", HIGH, "使用示例口令", file, f"{name}: {k}", "CLD-35", ln)
    return f


def check(path: Path, approved: list[str]) -> tuple[Found, list[str]]:
    f, n, plugins, versions = Found(), 0, [], []
    root = path if path.is_dir() else path.parent
    for p in files(path, "*.yml", "*.yaml"):
        text, rel = read(p), str(p.relative_to(root))
        try:
            docs = yaml_docs(text)
        except yaml.YAMLError:
            continue
        for d in docs:
            if "model_list" in d:
                f += litellm(d, text, rel, approved)
                n += 1
            elif is_agentgateway(d):
                f += agentgateway(d, text, rel)
                n += 1
            if d.get("kind") == "WasmPlugin":
                plugins.append((d, rel, text))
            for img, env, cmd, name, ln, complete in running(d, text):
                if GATEWAY_IMAGE.search(img):
                    f += image(img, env, rel, name, ln, cmd, complete)
                    n += 1
        # LiteLLM has its own rules above; the versions of the others come from the OSV data of K26.
        versions += [u for u in aivuln.read_yaml(text, rel, p.parent) if u.component and u.component.name in ("One API", "New API", "Higress")]
    if versions:
        data = aivuln.load()
        for u in dict.fromkeys(versions):
            n += u.component.name == "Higress"
            if u.version:
                f += aivuln.summary(u, data)
            else:
                f.add("G022", MED, f"无法判断 {u.component.name} 的版本", u.file, u.raw, "CLD-35", u.line)
    found, notes = higress(plugins, approved)
    f += found
    n += len(plugins)
    if not n:
        raise ValueError("没有找到 LiteLLM、One API、New API、Higress、Portkey 或 agentgateway 的配置")
    return f, [f"检查了 {n} 处网关配置。网络暴露和容器权限用 deploy-check 检查", *notes]


# ---------- live test ----------

def probe(url: str, token: str = "", model: str = "") -> tuple[Found, list[str]]:
    """For a gateway you run yourself. Sends at most five small requests. It never tries passwords."""
    import httpx2
    f, notes, base = Found(), [], url.rstrip("/")
    call = lambda method, path, **k: httpx2.request(method, base + path, timeout=30, **k)
    body = {"model": model or "adss-no-such-model", "messages": [{"role": "user", "content": "ping"}], "max_tokens": 1}
    models = base + ("/models" if base.endswith("/v1") else "/v1/models")
    path = "" if base.endswith("/v1") else "/v1"
    r = httpx2.get(models, timeout=30)
    if r.status_code == 200:
        f.add("G030", HIGH, "不带凭证就能列出模型", url, f"GET {path}/models → 200", "CLD-35")
    r = call("POST", f"{path}/chat/completions", json=body, headers={"Authorization": "Bearer adss-invalid"})
    if r.status_code not in (401, 403):
        f.add("G031", CRIT if r.status_code == 200 else HIGH, "无效凭证没有被拒绝", url, f"POST {path}/chat/completions → {r.status_code}", "CLD-35")
    for doc in ("/openapi.json", "/docs"):
        if httpx2.get(re.sub(r"/v1$", "", base) + doc, timeout=30).status_code == 200:
            f.add("G024", LOW, "接口文档对外公开", url, doc, "CLD-39")
    if token and model and re.search(r"//(localhost|127\.0\.0\.1)", base):
        hit = threading.Event()
        s = socket.create_server(("127.0.0.1", 0))
        s.settimeout(8)

        def wait():
            try:
                c, _ = s.accept()
                hit.set()
                c.close()
            except OSError:
                pass
        t = threading.Thread(target=wait, daemon=True)
        t.start()
        own = f"http://127.0.0.1:{s.getsockname()[1]}"
        try:
            call("POST", f"{path}/chat/completions", json={**body, "api_base": own, "base_url": own}, headers={"Authorization": f"Bearer {token}"})
        except httpx2.HTTPError:
            pass
        t.join(1)
        s.close()
        if hit.is_set():
            f.add("G032", CRIT, "调用方可以指定上游地址：密钥和内容会被发到任意主机", url, "请求中的 api_base 生效", "CLD-39")
    else:
        notes.append("没有测试上游地址覆盖：需要本机网关、--token-env 和 --model")
    return f, notes


def register(sub) -> None:
    import os
    p = sub.add_parser("gateway-check", help="K29 自建模型网关检查（LiteLLM、One API、New API、Higress、Portkey、agentgateway 和在线测试）")
    p.add_argument("path", type=Path, nargs="?")
    p.add_argument("--probe", metavar="URL", help="测试你自己管理的网关")
    p.add_argument("--content", action="store_true", help="和 --probe 一起使用：再测试上游是否改写命令、截断输入、加入隐藏提示或破坏流式回答（通常 4 至 6 个请求，约 5000 个输入 Token）")
    p.add_argument("--token-env", help="保存有效令牌的环境变量名")
    p.add_argument("--model")
    p.add_argument("--approve-upstream", action="append", default=[], metavar="域名")
    p.add_argument("--format", choices=["text", "json"], default="text")

    def run(a) -> int:
        if bool(a.path) == bool(a.probe):
            raise ValueError("在配置路径和 --probe 中选择一个")
        token = os.environ.get(a.token_env or "", "")
        if a.content and not (a.probe and token and a.model):
            raise ValueError("--content 需要 --probe、--token-env（变量不能为空）和 --model")
        f, notes = check(a.path, a.approve_upstream) if a.path else probe(a.probe, token, a.model or "")
        if a.content:
            found, more = relayprobe.probe(a.probe, token, a.model)
            f, notes = f + found, notes + more
        return conclude(f, "gwaudit", str(a.path or a.probe), a.format, notes)
    p.set_defaults(fn=run)
