# Agent 身份和离职核销 `nonhuman-identity`

给每个 Agent 独立的身份和短期令牌，接入公司登录，在员工离职或调岗时找出其名下的身份、密钥和定时任务。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `nonhuman-identity agent` | Agent 身份与短期令牌 | [非人类身份与短期凭证（K12）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k12) |
| `nonhuman-identity person-rights` | 人员的权限：与 Agent 的授权取交集 | [非人类身份与短期凭证（K12）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k12) |
| `nonhuman-identity company-login` | 接入公司的身份提供方（OIDC）：员工登录和工作负载身份 | [非人类身份与短期凭证（K12）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k12) |
| `nonhuman-identity offboarding` | 离职核销：某人名下的身份、密钥和定时任务，以及依赖此人批准的记录 | [非人类身份与短期凭证（K12）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k12) |
| `nonhuman-identity application-grants` | 员工授权给外部应用的权限：没有批准的 AI 应用、删除命令和删除后的核对 | [非人类身份与短期凭证（K12）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k12) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/nonhuman-identity
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

一起安装的工具：

| 工具 | 为什么需要 |
|---|---|
| [`ai-asset-registry`](../ai-asset-registry/README.md) | 每个身份属于一项已登记的资产 |

可选的工具写在方括号中，例如 `uv pip install "./packages/nonhuman-identity[company-login]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `company-login` | [`credential-management`](../credential-management/README.md) | 网页登录：公司登录的客户端密钥只在密钥库中 |
| `offboarding` | [`action-verification`](../action-verification/README.md)、[`credential-management`](../credential-management/README.md)、[`decision-review`](../decision-review/README.md)、[`incident-response`](../incident-response/README.md) | offboarding：查找离职人员名下的核验、密钥、复核和授权；没有装的工具逐项列出，并返回未完成 |

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
nonhuman-identity agent list
```

预期退出码是 0。新的状态目录中没有身份，所以没有输出。

## 常用任务

```bash
nonhuman-identity agent create <Agent> --asset <资产> --owner <负责人> --mode obo --grant crm-api=read      # 资产先在 ai-asset-registry 登记
nonhuman-identity agent revoke <Agent> --reason <原因>
nonhuman-identity agent stale                                                                              # 很久没有使用的身份
nonhuman-identity company-login check examples/company-login.yaml                                          # 检查公司登录的配置
nonhuman-identity offboarding list <人员>                                                                  # 名下的每一项和状态
nonhuman-identity application-grants list --approved examples/approved-applications.yaml                   # 员工授权给了哪些外部应用
```

其他子命令和参数用 `nonhuman-identity --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
