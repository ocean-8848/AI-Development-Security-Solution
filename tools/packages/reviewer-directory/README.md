# 评审人员和登录 `reviewer-directory`

登记可以批准的人员、角色和口令。其他工具中写有 `--by <人员>` 的命令都用这里的人员。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `reviewer-directory` | 人员与审批身份 | [公共入口](../../../handbook/content/capabilities/overview/P00-overview.md#37-公共入口) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/reviewer-directory
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/reviewer-directory[offboarding]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `offboarding` | [`nonhuman-identity`](../nonhuman-identity/README.md) | deactivate 和 change-role：查找此人名下的身份和批准；没有它时，写明没有核对 |

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
reviewer-directory add me --name 我 --role admin --phone 010-1
```

预期退出码是 0。输入两次新口令（至少 12 个字符），再记下恢复码，它只显示一次。目录为空时，第一个人必须是 `admin`。

## 常用任务

```bash
reviewer-directory add sec1 --name <姓名> --role security --phone <号码> --by me      # 之后增加人员要管理员登录
reviewer-directory list
reviewer-directory change-role <人员> --role <新角色> --by me                         # 调岗
reviewer-directory deactivate <人员> --by me                                          # 离职
```

- 忘记口令、恢复码和锁定：[登录、退出和忘记口令](../../README.md#登录退出和忘记口令)
- 给定时任务签发身份：[没有人在场的定时任务](../../README.md#没有人在场的定时任务)

其他子命令和参数用 `reviewer-directory --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
