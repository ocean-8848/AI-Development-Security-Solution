"""Command `security-dashboard`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("read_only_console", "本地只读控制台"),
}


def main() -> None:
    cli_support.run("security_dashboard", "本地只读控制台", COMMANDS)
