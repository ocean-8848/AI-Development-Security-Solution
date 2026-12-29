"""Command `credential-management`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("credential_command", "K11 密钥库、轮换、清单审计、用量对账和密钥扫描"),
}


def main() -> None:
    cli_support.run("credential_management", "保管、轮换和审计密钥", COMMANDS)
