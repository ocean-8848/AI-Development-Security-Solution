# 带外核验 `action-verification`

付款、改收款账户、重置凭证或导出数据之前，用另一条渠道核实，再由第二个人批准。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `action-verification` | 关键操作带外核验 | [高风险操作带外核验（K22）](../../../handbook/content/capabilities/governance/P01-governance-people.md#k22) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/action-verification
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/action-verification[budget]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `budget` | [`nonhuman-identity`](../nonhuman-identity/README.md) | budget reserve 和 submit：核对 Agent 的令牌 |

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
reviewer-directory add me --name 我 --role admin --phone 010-1                                                           # 人员目录为空时先登记自己
action-verification request payment --by me --channel chat --subject '{"payee":"A","account":"1","amount":100}'     # 本人输入口令
```

预期退出码是 0，输出 `OOB-` 开头的编号。请求停在"等待回拨"，还不能执行。

## 常用任务

### 从请求到放行

```bash
action-verification contact <收款方> --phone <号码> --by <人员>            # 先登记回拨号码，由另一人确认
action-verification callback <编号> --by <人员> --result confirmed
action-verification approve <编号> --by <第二人>
action-verification release <编号> --by <有权批准的人>                     # 得到一次性凭据，由执行系统兑换
action-verification freeze <编号> --by <人员> --reason <原因>              # 怀疑是伪造时马上冻结
```

支付 Agent 的共享预算用 `action-verification budget --help` 查看，离线演练是 `python examples/payment_drill.py`。

其他子命令和参数用 `action-verification --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
