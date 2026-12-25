"""Command `nonhuman-identity`."""
from inspection_runtime import cli_support

COMMANDS = {
    "agent": ("agent_identities", "K12 Agent 身份与短期令牌"),
    "offboarding": ("offboarding", "K12 离职核销：某人名下的身份、密钥和定时任务，以及依赖此人批准的记录"),
}


def main() -> None:
    cli_support.run("nonhuman_identity", "Agent 的身份、短期令牌和负责人离职后的核销", COMMANDS)
