"""Command `endpoint-inventory`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("inventory_command", "K02 影子 AI 发现"),
}


def main() -> None:
    cli_support.run("endpoint_inventory", "盘点办公终端和日志中的 AI 服务、组件和模型入口", COMMANDS)
