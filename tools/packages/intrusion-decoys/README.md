# 入侵诱饵 `intrusion-decoys`

发放没有任何权限的诱饵凭证，架设没有真实数据的诱饵网页。有人碰它们，就说明有人在找东西。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `intrusion-decoys credentials` | 诱饵凭证：发放、撤回、列出、在日志中查找 | [入侵诱饵与诱饵凭证（K34）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k34) |
| `intrusion-decoys example` | 诱饵的示例配置 | [入侵诱饵与诱饵凭证（K34）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k34) |
| `intrusion-decoys bundle` | 从配置生成诱饵端的文件 | [入侵诱饵与诱饵凭证（K34）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k34) |
| `intrusion-decoys serve` | 诱饵端：一个没有真实数据的网页 | [入侵诱饵与诱饵凭证（K34）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k34) |
| `intrusion-decoys probe` | 从外面验证诱饵还在回答 | [入侵诱饵与诱饵凭证（K34）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k34) |
| `intrusion-decoys collect` | 读取诱饵的记录，写入新的接触 | [入侵诱饵与诱饵凭证（K34）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k34) |
| `intrusion-decoys report` | 一天或一个会话的报告 | [入侵诱饵与诱饵凭证（K34）](../../../handbook/content/capabilities/detection-response/P06-detect-respond.md#k34) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/intrusion-decoys
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
intrusion-decoys credentials list
```

预期退出码是 0，新的状态目录中是"0 个诱饵凭证"。

## 常用任务

```bash
intrusion-decoys credentials issue --help                                   # 发放诱饵凭证，原文只显示一次
intrusion-decoys credentials find <日志> --where <系统名>                    # 在真实系统的日志中查找
intrusion-decoys example > old-reports.yaml                                 # 诱饵网页的示例配置，样子要改为自己的
intrusion-decoys bundle old-reports.yaml --out bundle.json --by <人员>      # 诱饵端的唯一文件
intrusion-decoys probe old-reports.yaml                                     # 从外面确认它还在回答
intrusion-decoys collect old-reports.yaml <取回的目录>                      # 有新的接触时返回 1
```

诱饵端的部署见[部署目录](../../deploy/README.md)。

其他子命令和参数用 `intrusion-decoys --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
