# 密钥管理 `credential-management`

保管和轮换密钥，扫描代码中的密钥，跟踪泄露的旧值有没有真的吊销。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `credential-management` | 密钥库、轮换、清单审计、用量对账和密钥扫描 | [密钥管理与密钥扫描（K11）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k11) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/credential-management
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/credential-management[registry]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `registry` | [`ai-asset-registry`](../ai-asset-registry/README.md) | audit：核对应用是否批准（KEY10）；没有它时，报告写明没有核对 |

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
credential-management app-check samples/appkeys/bad
```

预期退出码是 2，列出应用代码中使用密钥的错误，例如把密钥放进网址。

## 常用任务

```bash
credential-management scan <仓库> --history                                              # 代码和 Git 历史中的密钥
credential-management put <名称> --agent <Agent> --owner <负责人> --provider <提供方>     # 保存或轮换；值从终端读取
credential-management disable <名称> --reason <原因>                                      # 怀疑泄露：先停用，再调查
credential-management pending-revocations                                                 # 还没有在提供方吊销的旧值
credential-management audit                                                               # 负责人、共用和超期
```

密钥在 HashiCorp Vault 中时，用 `credential-management link-external --help`，配置见 `examples/external-vault.yaml`。

其他子命令和参数用 `credential-management --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
