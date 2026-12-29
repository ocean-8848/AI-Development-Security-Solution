"""Command `configuration-checks`."""
from inspection_runtime import cli_support

COMMANDS = {
    "deployment": ("deployment.deployment_boundary", "K26 AI 应用部署边界检查（Dockerfile、Compose、Kubernetes）"),
    "component-vulnerabilities": ("vulnerabilities.component_vulnerabilities", "K26 AI 组件的公开漏洞：按版本匹配本地的 OSV 数据"),
    "repository": ("repository.repository_review", "K26 一次检查一个仓库的全部部署文件和网关配置：只读，默认只报告"),
    "behaviour-drift": ("behaviour_drift", "K26 对比声明的行为基线与审计日志"),
    "workflow": ("workflow_review", "K27 工作流审计（Dify DSL、n8n 导出文件）"),
    "runtime": ("agent_runtime.runtime_assessment", "K31 Agent 运行环境体检"),
    "personal-agent": ("agent_runtime.personal_agent", "K31 自托管个人 Agent（OpenClaw 类）：读入它自己的安全审计，检查配置文件中的危险设置"),
    "cloud-development": ("cloud_development", "K32 云端研发环境检查（云 IDE 自动执行配置、CI 中的 AI Agent）"),
    "model-gateway": ("gateway.gateway_configuration", "K29 自建模型网关检查（LiteLLM、One API、New API、Higress、Portkey、agentgateway 和在线测试）"),
    "baseline": ("workstation.managed_baseline", "K13 编码 Agent 安全基线；K30 公司账号、浏览器和云模型平台策略"),
    "client-access": ("workstation.client_access", "K30 检查这台电脑能不能绕过公司 AI 网关"),
}


def main() -> None:
    cli_support.run("configuration_checks", "检查终端、云端、部署、工作流和网关的配置", COMMANDS)
