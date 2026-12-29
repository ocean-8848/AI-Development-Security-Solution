"""Command `content-labeling`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("labels", "K19 AI 生成内容标识"),
}


def main() -> None:
    cli_support.run("content_labeling", "为 AI 生成的内容加标识，并检查标识", COMMANDS)
