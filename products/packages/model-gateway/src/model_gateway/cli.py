"""Command `model-gateway`."""
from inspection_runtime import cli_support

COMMANDS = {
    "": ("model_routing", "K06 模型网关"),
}


def main() -> None:
    cli_support.run("model_gateway", "所有模型调用的入口：认证、白名单、脱敏、额度和日志", COMMANDS)
