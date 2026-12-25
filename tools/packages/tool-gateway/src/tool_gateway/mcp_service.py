"""K07 command `mcp`: the policy gateway as an MCP server. A client starts it in place of the servers behind it."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from security_policies.tool_call_policy import Policy
from . import call_gateway


def settings(policy: Policy, llm: str | None) -> Policy:
    """`llm`: on or off from the command line. None: what the policy file says in llm_results."""
    return policy if llm is None else replace(policy, llm_results=llm == "on")


def arguments(p) -> None:
    x = p.add_subparsers(dest="action", required=True).add_parser("serve", help="启动网关，由 MCP 客户端通过标准输入输出连接")
    x.add_argument("policy", type=Path)
    x.add_argument("--llm", choices=["on", "off"], help="是否用大模型检查工具结果；没有写时按策略文件的 llm_results")
    x.add_argument("--task", help="这个会话所属的业务任务，先用 tool-gateway policy task <编号> 登记")

    def serve(a) -> int:
        policy = settings(Policy.load(a.policy), a.llm)
        call_gateway.build(policy, call_gateway.Engine(policy, task=a.task)).run(show_banner=False)
        return 0
    p.set_defaults(fn=serve)
