# 配置检查和托管基线 `configuration-checks`

检查部署文件、AI 组件的版本、模型网关、工作流和运行环境，并生成编码 Agent 的托管基线。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `configuration-checks deployment` | AI 应用部署边界检查（Dockerfile、Compose、Kubernetes） | [AI 部署与行为基线检查（K26）](../../../handbook/content/products/P05-posture.md#k26) |
| `configuration-checks component-vulnerabilities` | AI 组件的公开漏洞：按版本匹配本地的 OSV 数据 | [AI 部署与行为基线检查（K26）](../../../handbook/content/products/P05-posture.md#k26) |
| `configuration-checks repository` | 一次检查一个仓库的全部部署文件和网关配置：只读，默认只报告 | [AI 部署与行为基线检查（K26）](../../../handbook/content/products/P05-posture.md#k26) |
| `configuration-checks behaviour-drift` | 对比声明的行为基线与审计日志 | [AI 部署与行为基线检查（K26）](../../../handbook/content/products/P05-posture.md#k26) |
| `configuration-checks workflow` | 工作流审计（Dify DSL、n8n 导出文件） | [AI 工作流编排审计（K27）](../../../handbook/content/products/P05-posture.md#k27) |
| `configuration-checks runtime` | Agent 运行环境体检 | [Agent 运行环境体检（K31）](../../../handbook/content/products/P05-posture.md#k31) |
| `configuration-checks personal-agent` | 自托管个人 Agent（OpenClaw 类）：读入它自己的安全审计，检查配置文件中的危险设置 | [Agent 运行环境体检（K31）](../../../handbook/content/products/P05-posture.md#k31) |
| `configuration-checks cloud-development` | 云端研发环境检查（云 IDE 自动执行配置、CI 中的 AI Agent） | [云端研发环境检查（K32）](../../../handbook/content/products/P05-posture.md#k32) |
| `configuration-checks model-gateway` | 自建模型网关检查（LiteLLM、One API、New API、Higress、Portkey、agentgateway 和在线测试） | [AI 网关配置审计（K29）](../../../handbook/content/products/P05-posture.md#k29) |
| `configuration-checks baseline` | 编码 Agent 安全基线；公司账号、浏览器和云模型平台策略 | [研发 Agent 基线管理（K13）](../../../handbook/content/products/P05-posture.md#k13)、[AI 账号与浏览器管控（K30）](../../../handbook/content/products/P05-posture.md#k30) |
| `configuration-checks client-access` | 检查这台电脑能不能绕过公司 AI 网关 | [AI 账号与浏览器管控（K30）](../../../handbook/content/products/P05-posture.md#k30) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `products/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/configuration-checks
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/configuration-checks[sandbox]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `sandbox` | [`execution-isolation`](../execution-isolation/README.md) | runtime：在沙箱中探测隔离是否有效 |
| `scanner` | [`component-trust`](../component-trust/README.md) | model-gateway 和 repository：检查 LiteLLM 后面的 MCP Server；没有它时，转人工 |

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
configuration-checks deployment samples/deploy/bad
```

预期退出码是 2，列出容器和编排文件中的问题。

## 常用任务

```bash
configuration-checks repository <仓库>                          # 一次检查一个仓库的全部部署文件和网关配置，默认只报告
configuration-checks runtime                                    # 当前环境能接触到的凭证和网络，不显示值
configuration-checks component-vulnerabilities check <目录>     # AI 组件有没有公开漏洞
configuration-checks client-access check --gateway https://ai-gw.example.com --probe     # 这台电脑能不能绕过公司网关
```

### 代码在哪里

模块在 `src/configuration_checks/` 中，按检查的对象分目录：

| 目录或文件 | 检查什么 | 命令 |
|---|---|---|
| `deployment/` | Dockerfile、Compose 和 Kubernetes 文件 | `deployment` |
| `vulnerabilities/` | AI 组件的版本和公开漏洞 | `component-vulnerabilities` |
| `gateway/` | 自建模型网关的配置，以及网关和中转服务的在线测试 | `model-gateway` |
| `repository/` | 整个仓库：调用上面三个目录的检查，再处理已接受的问题、报告和修复建议 | `repository` |
| `workstation/` | 员工电脑：编码 Agent 和浏览器的托管基线，能不能绕过公司网关 | `baseline`、`client-access` |
| `agent_runtime/` | Agent 运行的环境能接触到什么，自托管个人 Agent 的设置 | `runtime`、`personal-agent` |
| `workflow_review.py` | Dify 和 n8n 的工作流 | `workflow` |
| `behaviour_drift.py` | 声明的行为和审计日志是否一致 | `behaviour-drift` |
| `cloud_development.py` | 云 IDE 的自动执行配置，CI 中的 AI Agent | `cloud-development` |

- 最上层的其他文件由几个目录共用，例如 `untrusted_files.py` 读取不可信的文件，`model_upstreams.py` 检查上游地址。
- 数据文件都在 `resources/`。
- 引用同一个目录的模块写 `from .模块 import`，引用其他目录的模块写完整名称 `from configuration_checks.目录.模块 import`。

### 托管基线的文件放在哪里

`configuration-checks baseline compile <基线> --out <目录>` 另外生成 `npmrc`、`pip.conf`、`brew.env`、`codex-managed_config.toml`、`squid-egress.conf` 和三个 `.plist`：

| 文件 | 放在员工电脑的哪里 |
|---|---|
| `npmrc` | npm 的全局配置，位置用 `npm config get globalconfig` 查看 |
| `pip.conf` | macOS：`/Library/Application Support/pip/pip.conf`；Linux：`/etc/pip.conf` |
| `brew.env` | `/etc/homebrew/brew.env` |
| `codex-managed_config.toml` | `/etc/codex/managed_config.toml` |
| `com.anthropic.claudecode.plist`、`com.google.Chrome.plist`、`com.microsoft.Edge.plist` | 不直接放置。在 MDM 中作为配置描述文件的自定义设置上传 |
| `squid-egress.conf` | 公司的出站代理，不放在员工电脑上 |
| `secure_coding_standard.yaml` | 不单独放置。`deploy/workstation/coding-standard/install-standard.sh` 用它核对规范目录和基线目录是同一个版本 |

其他子命令和参数用 `configuration-checks --help` 查看。全部工具见 [`products/README.md`](../../README.md)。
