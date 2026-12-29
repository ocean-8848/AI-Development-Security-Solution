"""Command `action-verification`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("verification_command", "K22 关键操作带外核验"),
}


def main() -> None:
    cli_support.run("action_verification", "关键操作执行前，用另一条渠道核实", COMMANDS)
