# AI 资产登记 `ai-asset-registry`

登记模型、Agent 和组件，算出等级，列出批准之前还缺什么。其他工具用它判断一项资产有没有批准。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `ai-asset-registry` | 资产清单与准入 | [AI 资产与准入平台（K01）](../../../handbook/content/capabilities/governance/P01-governance-people.md#k01) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/ai-asset-registry
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
ai-asset-registry add examples/agent-card.yaml
```

预期退出码是 0，输出编号 `AI-AGT-0001`、等级和 ⛔ 开头的缺口。有缺口时不能批准。

## 常用任务

```bash
ai-asset-registry record-check <编号> <检查名称> <文件>      # 把检查命令的 --format json 结果记到资产上
ai-asset-registry approve <编号> --by <安全人员>
ai-asset-registry due                                       # 快到期的复审和风险接受
ai-asset-registry supplier-impact <供应商>                  # 供应商出事时，列出受影响的资产
```

检查结果的格式见[检查结果的 JSON](../../README.md#检查结果的-json)。

其他子命令和参数用 `ai-asset-registry --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
