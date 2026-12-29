"""Command `development-review`."""
from inspection_runtime import cli_support

COMMANDS = {
    "coding-standard": ("coding_standard", "K13 安全编码规范：下发到 AI 编码工具的上下文，并检查代码"),
    "changes": ("change_checks", "K23 AI 变更闸门"),
    "design": ("design_review", "K24 需求和设计安全评审"),
    "prototype": ("prototype_checks", "K25 原型和 AI 生成应用检查（行级安全、浏览器中的密钥、公开规则）"),
    "code": ("code_audit", "K20 AI 代码审计工作台"),
    "merge-request": ("merge_request_command", "K20 合并请求代码审计：本机、流水线或常驻服务"),
}


def main() -> None:
    cli_support.run("development_review", "需求、设计、代码变更和合并请求的安全评审", COMMANDS)
