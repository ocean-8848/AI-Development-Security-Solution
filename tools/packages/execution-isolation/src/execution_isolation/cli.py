"""Command `execution-isolation`."""
from inspection_runtime import cli_support

COMMANDS = {
    "sandbox": ("disposable_sandbox", "K14 一次性沙箱与动态测试"),
    "egress": ("network_egress", "K15 出站代理"),
    "credential-proxy": ("credential_proxy", "K15 凭证代理：Agent 调用 API 和 Git，但拿不到真实密钥"),
}


def main() -> None:
    cli_support.run("execution_isolation", "在隔离环境中运行程序，并限制出站", COMMANDS)
