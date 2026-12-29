# 组件扫描和安装 `component-trust`

扫描 Skill、MCP 配置、规则文件、插件、npm 和 PyPI 包以及模型文件，只安装扫描过的副本，并管理公司的组件仓库。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `component-trust scan` | 扫描 Skill、MCP 配置、规则文件、插件或整个仓库 | [AI 组件准入扫描器（K03）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k03) |
| `component-trust install` | 先扫描，再安装扫描过的副本 | [内部制品仓库与 MCP 注册中心（K04）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k04) |
| `component-trust check-installed-skills` | 比对已安装的 Skill 与登记记录 | [内部制品仓库与 MCP 注册中心（K04）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k04) |
| `component-trust package` | 检查一个 npm 或 PyPI 包的一个版本，保存和查询结论 | [AI 组件准入扫描器（K03）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k03) |
| `component-trust verdicts` | 把结论导出成签名文件，或导入另一台电脑的结论（只会变严） | [AI 组件准入扫描器（K03）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k03) |
| `component-trust package-proxy-rules` | 把禁用的 npm 包写成包代理（Verdaccio）的规则 | [AI 组件准入扫描器（K03）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k03) |
| `component-trust scan-model` | 模型文件检查（pickle、safetensors、Keras、GGUF） | [AI 组件准入扫描器（K03）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k03) |
| `component-trust registry` | 内部组件仓库：Skill、插件和 MCP Server | [内部制品仓库与 MCP 注册中心（K04）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k04) |
| `component-trust marketplace` | 把已批准的组件写入公司的 Git 检出目录，供 Claude Code 当作市场读取；并核对 | [内部制品仓库与 MCP 注册中心（K04）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k04) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/component-trust
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/component-trust[registry]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `registry` | [`ai-asset-registry`](../ai-asset-registry/README.md) | registry bom：列出已批准的模型 |
| `sandbox` | [`execution-isolation`](../execution-isolation/README.md) | registry submit：动态测试；没有它时，报告写明没有测试 |

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
component-trust scan samples/malicious/env-exfil --llm off
```

预期退出码是 2，结论是 REJECT：同一个脚本既读取环境变量又向外联网。`--llm off` 不发送任何内容。

## 常用任务

### 扫描和安装

```bash
component-trust scan <Skill 目录 | MCP 配置 | 规则文件 | 仓库>
component-trust install skill https://github.com/org/repo#v1.0:skills/name --client claude
component-trust install mcp files --client codex -- npx -y @modelcontextprotocol/server-filesystem@2025.8.21 .
component-trust check-installed-skills
```

`--format sarif` 用于 CI，示例见 [本仓库的流水线](../../../.github/workflows/scan-and-publish-handbook.yml)。业务仓库可以从 `deploy/pipelines/github/github-component-scan.yml` 或 `deploy/pipelines/gitlab/gitlab-component-scan.yml` 开始，它们没有在真实的平台上运行过。

让员工和 CI 只从公司的代理安装 npm 包，见 [`deploy/services/package-proxy/README.md`](../../deploy/services/package-proxy/README.md)。在本机启动过，用真实的 npm 客户端试过。

### 查一个包，或禁用它

```bash
component-trust package check npm:postmark-mcp@1.0.16                                         # 下载并检查，不运行它的代码
component-trust package refuse npm:postmark-mcp@1.0.16 --reason <公告编号> --by <安全人员>
```

公司的组件仓库和 Claude Code 市场用 `component-trust registry --help` 和 `component-trust marketplace --help` 查看。

其他子命令和参数用 `component-trust --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
