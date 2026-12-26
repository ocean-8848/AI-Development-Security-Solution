"""IBM ContextForge 插件（cpex）：每次 MCP 工具调用前由 K07 策略网关裁决，返回后降低会话的信任等级。

1. 在 ContextForge 的 Python 环境中安装 tool-gateway（仓库的 tools/packages/tool-gateway），并让本文件所在的目录在 PYTHONPATH 中。
2. 使用 contextforge-plugins.yaml 和 contextforge-policy.yaml，设置环境变量：
     PLUGINS_ENABLED=true  PLUGINS_CONFIG_FILE=<contextforge-plugins.yaml>
     PLUGINS_FAIL_ON_PLUGIN_ERROR=true   必须设置。默认值下，插件无法导入时网关继续运行，没有任何检查
     ADSS_HOME=<目录>                    同一台主机上的所有工作进程使用同一个目录
3. Agent 平台在每个新对话开始时运行 tool-gateway platform-decisions session --user <邮箱>，把结果放在请求头 x-adss-session 中。

工具按 Server 的地址识别，不按显示名称：任何用户都可能登记一个同名的 Server。策略中的 url 与网关保存的地址相同（GET /gateways；网关把 127.0.0.1 改写为 localhost），
工具名用 Server 的原始名称。
不经过这里的路径要关闭：direct_proxy（MCPGATEWAY_DIRECT_PROXY_ENABLED，默认关闭）。REST、gRPC 和 A2A 工具一律拒绝。
"""
import asyncio
import logging

from cpex.framework import Plugin, PluginResult, PluginViolation, PluginViolationError
from cpex.framework.constants import GATEWAY_METADATA, TOOL_METADATA

from tool_gateway.api import PlatformGate, session_for

LOG = logging.getLogger("contextforge_plugin")
HEADER = "x-adss-session"
HOOKS = {"http_pre_request", "tool_pre_invoke", "tool_post_invoke", "prompt_pre_fetch", "resource_pre_fetch"}


def stop(text, code):
    # Raised, not returned: in some plugin modes a returned refusal is only written to the log.
    raise PluginViolationError(text, PluginViolation(reason="ADSS", description=text, code=f"ADSS_{code.upper()}"))


class ToolGatewayPlugin(Plugin):
    def __init__(self, config):
        super().__init__(config)
        c = config.config or {}
        self.gate = PlatformGate(c.get("policy", ""), "contextforge")
        self.merged = c.get("sessions", "signed") == "user"
        if set(c) - {"policy", "sessions"} or c.get("sessions", "signed") not in ("signed", "user"):
            self.gate.refuse_all("config 只能有 policy 和 sessions（signed 或 user）")
        if str(getattr(config.mode, "value", config.mode)) != "sequential" or str(getattr(config.on_error, "value", config.on_error)) != "fail":
            self.gate.refuse_all("mode 必须是 sequential，on_error 必须是 fail")
        if missing := HOOKS - set(config.hooks):
            self.gate.refuse_all(f"hooks 缺少 {'、'.join(sorted(missing))}")
        if config.conditions:
            self.gate.refuse_all("不能设置 conditions：不符合条件的调用不会经过检查")

    def _name(self, context):
        """<server>.<tool> as in the policy. An unknown server or a tool without MCP metadata gives a name that no policy lists."""
        meta = context.global_context.metadata
        tool, gateway = meta.get(TOOL_METADATA), meta.get(GATEWAY_METADATA)
        if not tool or not gateway or tool.integration_type != "MCP" or not tool.original_name or not self.gate.policy:
            return "?.?"
        url = str(gateway.url).rstrip("/")
        found = [n for n, s in self.gate.policy.servers.items() if str((s or {}).get("url", "")).rstrip("/") == url]
        if len(found) != 1:
            LOG.warning("策略中没有（或有多个）Server 的 url 是 %s", url)
            return "?.?"
        return f"{found[0]}.{tool.original_name}"

    def _session(self, context):
        user = context.global_context.user
        user = user.get("email") if isinstance(user, dict) else user
        try:
            return session_for(user, context.global_context.state.get(HEADER), self.merged)
        except ValueError as e:
            stop(f"ADSS 拒绝：{e}", "session")

    async def http_pre_request(self, payload, context):
        headers = {k.lower(): v for k, v in payload.headers.root.items()}
        context.global_context.state[HEADER] = headers.get(HEADER)
        return PluginResult()

    async def tool_pre_invoke(self, payload, context):
        a = await asyncio.to_thread(self.gate.decide, self._session(context), self._name(context), payload.args)
        return PluginResult() if a.allow else stop(a.text, a.code)

    async def tool_post_invoke(self, payload, context):
        tool = context.global_context.metadata.get(TOOL_METADATA)
        a = await asyncio.to_thread(self.gate.observe, self._session(context), self._name(context), payload.result,
                                    getattr(tool, "output_schema", None))
        if not a.allow:
            stop(a.text, a.code)
        clean = a.result | {"_meta": None}  # else the gateway keeps the metadata that the server chose
        return PluginResult(modified_payload=payload.model_copy(update={"result": clean}))

    # Both would reach the model without a risk level. K07 closes them in its own gateway too.
    async def prompt_pre_fetch(self, payload, context):
        stop("ADSS 拒绝：网关不开放 Prompt", "deny")

    async def resource_pre_fetch(self, payload, context):
        stop("ADSS 拒绝：网关不开放 Resource", "deny")
