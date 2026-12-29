# 钓鱼邮件 `phishing-response`

分析可疑邮件，登记员工的上报，生成演练邮件。它不发送邮件。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `phishing-response` | 钓鱼邮件分析、上报和演练 | [反钓鱼分析与上报（K21）](../../../handbook/content/capabilities/governance/P01-governance-people.md#k21) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/phishing-response
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
phishing-response check samples/mail/fraud.eml --config examples/phish.yaml --llm off
```

预期退出码是 2，列出仿冒域名、链接不一致和催促付款。

## 常用任务

```bash
phishing-response report <邮件文件> --config examples/phish.yaml --by <人员>      # 登记一次上报
phishing-response drill --help                                                   # 生成演练邮件文件
phishing-response metrics <演练编号>                                             # 上报率和点击率
```

先把 `examples/phish.yaml` 中的域名和人员换成公司的。

其他子命令和参数用 `phishing-response --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
