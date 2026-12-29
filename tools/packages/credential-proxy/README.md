# 凭证代理 `credential-proxy`

让 Agent 调用 API 和 Git，但是拿不到真实的密钥。它持有密钥，所以单独成包，不与运行不可信程序的工具放在一起。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `credential-proxy` | 凭证代理：Agent 调用 API 和 Git，但拿不到真实密钥 | [出站控制与终端检测（K15）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k15) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/credential-proxy
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/credential-proxy[identity]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `identity` | [`nonhuman-identity`](../nonhuman-identity/README.md) | 核对 Agent 的令牌，签发令牌；没有它时，代理不启动 |
| `vault` | [`credential-management`](../credential-management/README.md) | 真实密钥只在密钥库中；没有它时，代理不启动 |

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
credential-proxy check examples/credential-proxy.yaml
```

预期退出码：装了两个可选的工具时是 2，因为样本中的密钥和 Agent 还没有登记；没有装时是 3，并写明缺少什么。

## 常用任务

先用 `credential-management put …` 存入密钥，用 `nonhuman-identity agent create …` 建立 Agent 的身份。`credential-proxy check …` 没有问题以后再启动：

```bash
credential-proxy serve examples/credential-proxy.yaml
```

配置中每一项的意思写在 `examples/credential-proxy.yaml` 的注释中。启动后，Agent 用 `credential-proxy token --help` 中的方法取得短期令牌。

其他子命令和参数用 `credential-proxy --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
