"""Command `execution-isolation`."""
from inspection_runtime import cli_support

COMMANDS = {
    "sandbox": ("disposable_sandbox", "K14 一次性沙箱与动态测试"),
    "egress": ("network_egress", "K15 出站代理"),
}


def main() -> None:
    cli_support.run("execution_isolation", "在隔离环境中运行程序，并限制出站", COMMANDS)
