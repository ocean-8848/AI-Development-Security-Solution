"""Command `component-trust`."""
from inspection_runtime import cli_support

COMMANDS = {
    "scan": ("component_scan", "K03 扫描 Skill、MCP 配置、规则文件、插件或整个仓库"),
    "install": ("quarantined_install", "K04 先扫描，再安装扫描过的副本"),
    "check-installed-skills": ("installed_components", "K04 比对已安装的 Skill 与登记记录"),
    "package": ("package_check", "K03 检查一个 npm 或 PyPI 包的一个版本，保存和查询结论"),
    "verdicts": ("verdict_exchange", "K03 把结论导出成签名文件，或导入另一台电脑的结论（只会变严）"),
    "package-proxy-rules": ("package_proxy_rules", "K03 把禁用的 npm 包写成包代理（Verdaccio）的规则"),
    "scan-model": ("model_file_scan", "K03 模型文件检查（pickle、safetensors、Keras、GGUF）"),
    "registry": ("artifact_registry", "K04 内部组件仓库：Skill、插件和 MCP Server"),
    "marketplace": ("plugin_marketplace", "K04 把已批准的组件写入公司的 Git 检出目录，供 Claude Code 当作市场读取；并核对"),
}


def main() -> None:
    cli_support.run("component_trust", "扫描、登记和安装 Skill、MCP 与模型文件", COMMANDS)
