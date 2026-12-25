"""Command `coding-agent-hooks`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("client_events", "供 Claude Code 和 Codex 调用"),
}


def main() -> None:
    # Both clients block a call only at exit code 2. At any other number they go on, so a hook that could not work must not end with 3
    cli_support.run("coding_agent_hooks", "供 Claude Code 和 Codex 的 Hook 调用", COMMANDS, not_done=2)
