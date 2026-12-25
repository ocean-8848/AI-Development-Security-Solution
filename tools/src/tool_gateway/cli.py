"""Command `tool-gateway`."""
from inspection_runtime import cli_support

COMMANDS = {
    "policy": ("call_gateway", "K07 MCP 策略网关"),
    "shared-mcp": ("shared_mcp_gateway", "K07 多人共用的 MCP 网关：公司统一登录，按角色可见，每次调用换取下游令牌"),
}


def main() -> None:
    cli_support.run("tool_gateway", "决定 Agent 的每次工具调用能不能执行", COMMANDS)
