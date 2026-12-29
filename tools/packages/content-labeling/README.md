# AI 内容标识 `content-labeling`

给 AI 生成的文件加上看得见的标识和签名，并检查标识。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `content-labeling` | AI 生成内容标识 | [AI 内容标识（K19）](../../../handbook/content/capabilities/governance/P01-governance-people.md#k19) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/content-labeling
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
content-labeling mark README.md demo-labeled.md --producer demo
```

预期退出码是 0，生成 `demo-labeled.md`。看完删除它。

## 常用任务

```bash
content-labeling check demo-labeled.md        # 标识在不在，签名有没有效
```

其他子命令和参数用 `content-labeling --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
