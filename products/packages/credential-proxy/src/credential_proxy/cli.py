"""Command `credential-proxy`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("proxy_service", "K15 凭证代理：Agent 调用 API 和 Git，但拿不到真实密钥"),
}


def main() -> None:
    cli_support.run("credential_proxy", "让 Agent 调用 API 和 Git，但拿不到真实密钥", COMMANDS)
