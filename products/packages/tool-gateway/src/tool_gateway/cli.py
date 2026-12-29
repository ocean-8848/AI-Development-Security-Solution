"""Command `tool-gateway`."""
from inspection_runtime import cli_support

COMMANDS = {
    "policy": ("call_gateway", "K07 网关的登记、审批、停止和审计"),
    "mcp": ("mcp_service", "K07 启动 MCP 策略网关，供客户端连接"),
    "shared-mcp": ("shared_mcp_gateway", "K07 多人共用的 MCP 网关：公司统一登录，按角色可见，每次调用换取下游令牌"),
    "approvals": ("approval_page", "K07 审批服务：登录后在网页上批准或拒绝，并通知聊天机器人"),
    "platform-decisions": ("platform_decisions", "K07 在其他 Agent 平台中使用网关裁决"),
}


def main() -> None:
    cli_support.run("tool_gateway", "决定 Agent 的每次工具调用能不能执行", COMMANDS)
