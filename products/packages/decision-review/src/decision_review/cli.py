"""Command `decision-review`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("decision_records", "K18 AI 决策记录、复核和质检"),
}


def main() -> None:
    cli_support.run("decision_review", "记录 AI 参与的决定，并安排人工复核", COMMANDS)
