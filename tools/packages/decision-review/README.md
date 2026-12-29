# AI 决定的复核 `decision-review`

记录 AI 参与的决定，安排人工复核。复核人先写下自己的判断，再看 AI 的结论。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `decision-review` | AI 决策记录、复核和质检 | [AI 决策记录与质检（K18）](../../../handbook/content/capabilities/governance/P01-governance-people.md#k18) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/decision-review
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
decision-review pending
```

预期退出码是 0，新的状态目录中没有待复核的决定。

## 常用任务

```bash
decision-review define examples/decision.yaml --by <负责人>        # 定义场景；文件中的 owner 要先登记为人员
decision-review review <决定编号> --by <复核人>
decision-review monitor <场景>                                    # 漂移和分组差异
decision-review trace <场景> --knowledge <文档@版本>              # 用过这个版本的全部决定
decision-review stop <场景> --by <人员> --reason <原因>           # 熔断：全部转人工
```

其他子命令和参数用 `decision-review --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
