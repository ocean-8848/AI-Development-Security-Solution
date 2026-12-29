# 检测、分诊和止损 `incident-response`

从各工具的审计日志中产生告警，分诊，再按剧本止损。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `incident-response violation-cases` | 违规意图识别（只告警） | [员工 AI 违规意图识别（K33）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k33) |
| `incident-response detection` | 检测与告警 | [AI 遥测与 SIEM 检测（K16）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k16) |
| `incident-response triage` | 告警分诊：取证、判断、反驳，由代码决定能不能关闭 | [AI 遥测与 SIEM 检测（K16）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k16) |
| `incident-response agent-risk` | 每个 Agent 的风险和原因：暴露面、影响范围、告警。只报告，不拦截 | [非人类身份与短期凭证（K12）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k12) |
| `incident-response containment` | 止损剧本 | [Agent 事件止损编排（K17）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k17) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/incident-response
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/incident-response[registry]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `registry` | [`ai-asset-registry`](../ai-asset-registry/README.md) | detection affected 和 settle：受影响的资产；没有它时，检测把模型都当作没有登记，分诊写明没有核对；agent-risk：资产卡片 |
| `scanner` | [`component-trust`](../component-trust/README.md) | 处置步骤 revoke_component；没有它时转为人工步骤 |
| `content` | [`content-protection`](../content-protection/README.md) | 处置步骤 take_down |
| `vault` | [`credential-management`](../credential-management/README.md) | 处置步骤 disable_secret 和 disable_secrets_of |
| `models` | [`model-gateway`](../model-gateway/README.md) | 处置步骤 disable_model |
| `identity` | [`nonhuman-identity`](../nonhuman-identity/README.md) | agent-risk；处置步骤 revoke_identity |

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
incident-response detection run
```

预期退出码是 0，新的状态目录中是"0 条新告警"。先运行 `python examples/lifecycle.py --llm off`，再把 `ADSS_HOME` 设为它显示的目录，就有数据可看。

## 常用任务

### 从告警到止损

```bash
incident-response detection alerts
incident-response detection show <告警编号>
incident-response triage run <告警编号>                                  # 分诊，需要模型端点
incident-response containment plan <告警编号>                            # 只显示步骤
incident-response containment run <告警编号> --by <安全人员>             # 执行
incident-response containment undo <处置编号> --by <安全人员>            # 误判时恢复
incident-response detection close <告警编号> --by <人员> --note <说明> --verdict benign
```

一个止损步骤用到的工具没有安装时，见上面可选工具的表。

### 检测阈值和复核

```bash
incident-response detection run --limits <阈值文件>        # 例如 UC-25: {count: 15}
incident-response containment plan <告警编号>              # 每条告警都有剧本：止损步骤，或者复核步骤
incident-response detection improve <告警编号> --by <人员> --owner <负责人> --action <改进什么> --days <天数>
incident-response detection improvements
```

默认阈值在一份编写的样本上试过，样本是 500 人的公司正常工作一周，不是真实数据。先用自己的历史数据运行，再调整。

违规部署的案件由 `incident-response violation-cases` 处理，步骤见[员工 AI 会话中的违规部署](../content-protection/README.md#员工-ai-会话中的违规部署)。

其他子命令和参数用 `incident-response --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
