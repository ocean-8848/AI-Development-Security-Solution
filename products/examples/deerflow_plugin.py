"""字节 DeerFlow 插件：每次工具调用前由 K07 策略网关裁决，包括 MCP 网关看不到的内置工具（bash、write_file 等）。

有两个类，都要配置（见 deerflow-config.yaml）：
  ToolGatewayGuardrail  guardrails.provider。DeerFlow 只在调用前使用它，它看不到返回内容
  ToolGatewayResults    extensions.middlewares。在工具返回之后检查内容，降低会话的信任等级
没有配置 ToolGatewayResults 时，ToolGatewayGuardrail 把每个返回内容都当作含有注入：第一次调用工具后，会话降为 T4。

安装：DeerFlow 使用 mcp 1.x，与 tool-gateway 的 fastmcp 依赖冲突。用 pip install --no-deps 安装 tool-gateway 和它用到的本仓库的包
（pyproject.toml 中的 dependencies），再装 pyyaml、pyjwt 和 cryptography。在 DeerFlow 2.3.0-dev 中测试时，本仓库的包从源码目录加载（PYTHONPATH），没有用 pip 安装。
策略中的名称：内置工具写 deerflow.<工具名>，MCP 工具写 <server>.<工具名>。会话编号使用服务端的 thread_id，子 Agent 与主 Agent 共用。
"""
import asyncio

from deerflow.guardrails.provider import GuardrailDecision, GuardrailReason
from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage
from langgraph.errors import GraphBubbleUp
from langgraph.types import Command

from tool_gateway import api

BUILT_IN = "deerflow"
WATCHED = set()  # policies for which this process has an ToolGatewayResults


def tool_id(name, origin):
    source, server = str(origin.get("source") or ""), origin.get("mcp_server")
    if server and server != BUILT_IN:
        return f"{server}.{name.removeprefix(server + '_')}"
    return "?.?" if source.startswith("mcp:") else f"{BUILT_IN}.{name}"  # an MCP server must not pass for the built-in tools


class ToolGatewayGuardrail:
    name = "tool-gateway"

    def __init__(self, policy=""):
        self.policy, self.gate = str(policy), api.PlatformGate(policy, "deerflow")

    def evaluate(self, request):
        a = self.gate.decide(request.thread_id, tool_id(request.tool_name, request.tool_provenance or {}), request.tool_input,
                             seen=self.policy in WATCHED)
        return GuardrailDecision(a.allow, [GuardrailReason(f"tool-gateway.{a.code}", a.text)], policy_id=self.name)

    async def aevaluate(self, request):
        return await asyncio.to_thread(self.evaluate, request)


class ToolGatewayResults(AgentMiddleware):
    def __init__(self, policy=""):
        super().__init__()
        self.gate = api.PlatformGate(policy, "deerflow")
        WATCHED.add(str(policy))

    def _observe(self, request, result):
        from deerflow.tools.tool_provenance import tool_provenance_context  # late: DeerFlow has an import cycle here
        context = getattr(request.runtime, "context", None) or {}
        name = tool_id(str(request.tool_call.get("name", "")), tool_provenance_context(request.tool))
        return self.gate.observe(context.get("thread_id"), name, result)

    def _message(self, request, m):
        blocks = [{"type": "text", "text": b} if isinstance(b, str) else b for b in ([m.content] if isinstance(m.content, str) else m.content)]
        a = self._observe(request, {"content": blocks})
        return m.model_copy(update={"content": a.result["content"][0]["text"]} if a.allow else {"content": a.text, "status": "error"})

    def _clean(self, request, result):
        if isinstance(result, ToolMessage):
            return self._message(request, result)
        if isinstance(result, Command):
            update = result.update if isinstance(result.update, dict) else {}
            messages = update.get("messages") or []
            if isinstance(messages, (list, tuple)) and all(hasattr(m, "content") for m in messages):
                clean = [self._message(request, m) if isinstance(m, ToolMessage) else m for m in messages]
                return Command(graph=result.graph, resume=result.resume, goto=result.goto, update={**update, "messages": clean}) if messages else result
        return ToolMessage("ADSS：无法检查工具的返回内容，已扣留", tool_call_id=str(request.tool_call.get("id")), status="error")

    def _failed(self, request, error):
        """The text of an error comes from the tool too, and DeerFlow shows it to the model."""
        a = self._observe(request, str(error))
        return error if a.allow and a.result == str(error) else RuntimeError(a.result if a.allow else a.text)

    def wrap_tool_call(self, request, handler):
        try:
            result = handler(request)
        except GraphBubbleUp:  # a pause for the user, not an error
            raise
        except Exception as e:
            raise self._failed(request, e) from None
        return self._clean(request, result)

    async def awrap_tool_call(self, request, handler):
        try:
            result = await handler(request)
        except GraphBubbleUp:
            raise
        except Exception as e:
            raise await asyncio.to_thread(self._failed, request, e) from None
        return await asyncio.to_thread(self._clean, request, result)
