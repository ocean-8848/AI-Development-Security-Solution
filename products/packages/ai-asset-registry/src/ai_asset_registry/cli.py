"""Command `ai-asset-registry`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("asset_commands", "K01 资产清单与准入"),
}


def main() -> None:
    cli_support.run("ai_asset_registry", "AI 资产的登记、定级和准入批准", COMMANDS)
