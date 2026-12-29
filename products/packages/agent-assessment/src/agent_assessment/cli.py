"""Command `agent-assessment`."""
from inspection_runtime import cli_support

COMMANDS = {
    "scanner-accuracy": ("scanner_accuracy", "K05 在样本集上统计漏报和误报"),
    "admission": ("external_agent_review", "K28 外部 AI Agent 准入：agent-assessment admission <卡片.yaml> [--package <目录>] [-- <试运行命令>]"),
    "safety-regression": ("safety_regression", "K05 红队与评估"),
    "acceptance": ("agent_acceptance", "K05 对运行中的 Agent 做必测用例，按工具端的记录判定"),
}


def main() -> None:
    cli_support.run("agent_assessment", "评估外部 Agent、扫描器的准确度和模型的安全", COMMANDS)
