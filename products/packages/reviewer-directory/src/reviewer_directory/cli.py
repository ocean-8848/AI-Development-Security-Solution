"""Command `reviewer-directory`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("reviewer_command", "人员与审批身份"),
}


def main() -> None:
    cli_support.run("reviewer_directory", "评审人员：登记、角色和停用", COMMANDS)
