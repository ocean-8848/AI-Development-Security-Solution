"""Command `content-protection`."""
from inspection_runtime import cli_support

COMMANDS = {
    "guard": ("content_guard", "K08 输入输出护栏"),
    "content-policy": ("content_policy", "K08 内容策略：系统提示泄露、内容类别、链接"),
    "gateway-guardrails": ("gateway_guardrails", "K08 用 LiteLLM、agentgateway、Portkey、Higress 自己的格式提供护栏"),
    "intent": ("intent_command", "K08 意图识别和公司规范"),
    "retrieval": ("retrieval_access", "K09 RAG 安全层"),
    "sensitive-data": ("data_classification", "K10 敏感数据识别、代码指纹和测试数据脱敏"),
}


def main() -> None:
    cli_support.run("content_protection", "检查进出模型的内容，控制检索范围，识别敏感数据", COMMANDS)
