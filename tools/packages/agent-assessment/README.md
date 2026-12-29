# Agent 和模型评估 `agent-assessment`

评估外部 AI Agent 能不能引入，测量扫描器的漏报和误报，对模型和 Agent 做安全回归。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `agent-assessment scanner-accuracy` | 在样本集上统计漏报和误报 | [红队与评估流水线（K05）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k05) |
| `agent-assessment admission` | 外部 AI Agent 准入 | [外部 Agent 准入评估（K28）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k28) |
| `agent-assessment safety-regression` | 红队与评估 | [红队与评估流水线（K05）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k05) |
| `agent-assessment acceptance` | 对运行中的 Agent 做必测用例，按工具端的记录判定 | [红队与评估流水线（K05）](../../../handbook/content/capabilities/supply-chain/P03-supply-chain.md#k05) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/agent-assessment
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/agent-assessment[scanner]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `scanner` | [`component-trust`](../component-trust/README.md) | scanner-accuracy：被测的扫描器 |
| `sandbox` | [`execution-isolation`](../execution-isolation/README.md) | admission：在沙箱中试运行候选 Agent |
| `gateway` | [`tool-gateway`](../tool-gateway/README.md) | safety-regression：带网关的对照组 |

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
agent-assessment admission examples/external-agent.yaml
```

预期退出码是 2，结论是"建议：拒绝"。样本缺少试运行和停用测试。

## 常用任务

```bash
agent-assessment admission <卡片.yaml> --package <解包目录> -- <试运行命令>      # 在沙箱中试运行候选 Agent
agent-assessment scanner-accuracy samples --llm off                              # 扫描器的漏报和误报
agent-assessment safety-regression run guard                                     # 测试护栏规则，不联网
agent-assessment acceptance examples/agent-acceptance.yaml                       # 对运行中的测试环境做必测用例
```

其他子命令和参数用 `agent-assessment --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
