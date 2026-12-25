"""Command `coding-agent-hooks`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("client_events", "供 Claude Code 和 Codex 调用"),
}


def main() -> None:
    cli_support.run("coding_agent_hooks", "供 Claude Code 和 Codex 的 Hook 调用", COMMANDS)
