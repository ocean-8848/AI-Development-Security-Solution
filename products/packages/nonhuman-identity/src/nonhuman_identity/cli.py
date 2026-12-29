"""Command `nonhuman-identity`."""
from inspection_runtime import cli_support

COMMANDS = {
    "agent": ("agent_identities", "K12 Agent 身份与短期令牌"),
    "person-rights": ("person_rights", "K12 人员的权限：与 Agent 的授权取交集"),
    "company-login": ("company_login_command", "K12 接入公司的身份提供方（OIDC）：员工登录和工作负载身份"),
    "offboarding": ("offboarding", "K12 离职核销：某人名下的身份、密钥和定时任务，以及依赖此人批准的记录"),
    "application-grants": ("application_grants", "K12 员工授权给外部应用的权限：没有批准的 AI 应用、删除命令和删除后的核对"),
}


def main() -> None:
    cli_support.run("nonhuman_identity", "Agent 的身份、短期令牌和负责人离职后的核销", COMMANDS)
