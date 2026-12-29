# 本地控制台 `security-dashboard`

在本机的一个网页中查看已安装工具的状态。只读，不能批准或修改。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `security-dashboard` | 本地只读控制台 | [公共入口](../../../handbook/content/capabilities/overview/P00-overview.md#37-公共入口) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/security-dashboard
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/security-dashboard[all]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `all` | [`ai-asset-registry`](../ai-asset-registry/README.md)、[`component-trust`](../component-trust/README.md)、[`credential-management`](../credential-management/README.md)、[`decision-review`](../decision-review/README.md)、[`endpoint-inventory`](../endpoint-inventory/README.md)、[`incident-response`](../incident-response/README.md)、[`nonhuman-identity`](../nonhuman-identity/README.md)、[`tool-gateway`](../tool-gateway/README.md) | 每个工具在页面上是一栏；没有安装的写“没有安装” |

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
security-dashboard
```

它一直运行，按 Ctrl+C 停止。用浏览器打开终端中显示的地址。没有安装的工具在页面上写"没有安装"。

## 常用任务

查看演示的结果：先运行 `python examples/lifecycle.py --llm off`，再用它显示的目录启动。

```bash
ADSS_HOME=<演示显示的目录> security-dashboard --port 8800
```

其他子命令和参数用 `security-dashboard --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
