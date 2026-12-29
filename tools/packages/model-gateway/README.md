# 模型网关 `model-gateway`

自研的模型网关：核对调用者和模型，给内容分级和脱敏，限制额度，记录日志。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `model-gateway` | 模型网关 | [模型调用网关（K06）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k06) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/model-gateway
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

一起安装的工具：

| 工具 | 为什么需要 |
|---|---|
| [`ai-asset-registry`](../ai-asset-registry/README.md) | 每次调用都核对模型是否批准 |
| [`content-protection`](../content-protection/README.md) | 每次调用都给内容分级并检查 |
| [`credential-management`](../credential-management/README.md) | 提供方的密钥只在密钥库中 |
| [`nonhuman-identity`](../nonhuman-identity/README.md) | 每次调用都核对调用者的令牌 |

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
model-gateway check examples/model-gateway.yaml
```

预期退出码是 1：样本中的主备模型连接同一个地址，会一起失效。

## 常用任务

```bash
model-gateway serve examples/model-gateway.yaml              # OpenAI 兼容接口和 Anthropic Messages 接口
model-gateway disable <模型> --reason <原因>                 # 立即停用一个模型
```

### 网关密钥泄露

```bash
model-gateway gateway-key block --user <人员或告警中的化名> --by <安全人员> --reason <原因>
model-gateway gateway-key block --user <人员> --by <安全人员> --litellm <地址> --admin-key vault://<名称> --reason <原因>
```

第二条同时停用这个人在 LiteLLM 的全部密钥。管理密钥先用 `credential-management put …` 存入，授权给 `adss-model-gateway`。LiteLLM 的部分只用本机的模拟服务测试过，先在测试环境验证。

限制密钥的来源：自研网关在 `examples/model-gateway.yaml` 中写 `sources` 和 `devices`；LiteLLM 前面的代理见 `examples/litellm_source_allowlist.nginx.conf`。

连接 LiteLLM 也可以用变量：

| 变量 | 作用 |
|---|---|
| `ADSS_LITELLM_URL`、`ADSS_LITELLM_ADMIN_KEY` | `model-gateway gateway-key` 连接的 LiteLLM。管理密钥只能写成 `vault://<名称>` |

### 用 LiteLLM 的 AI 网关

员工用公司账号登录，经 LiteLLM 使用模型。部署和检查的步骤见 [`deploy/services/litellm-gateway/README.md`](../../deploy/services/litellm-gateway/README.md)。只适合试点。整套容器在 GitHub 的主机上用替代的模型和登录服务启动过。 两个网关怎样选，见[用哪一个 AI 网关](../../deploy/README.md#用哪一个-ai-网关)。

其他子命令和参数用 `model-gateway --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
