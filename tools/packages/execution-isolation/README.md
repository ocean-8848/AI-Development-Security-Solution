# 隔离执行和出站控制 `execution-isolation`

在一次性沙箱中运行不可信的程序，用出站代理限制 Agent 能访问的域名。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `execution-isolation sandbox` | 一次性沙箱与动态测试 | [一次性执行沙箱（K14）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k14) |
| `execution-isolation egress` | 出站代理 | [出站控制与终端检测（K15）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k15) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/execution-isolation
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
execution-isolation sandbox run -- echo hello
```

预期退出码是 0，输出 `hello` 和沙箱的记录：写了几个文件，联网几次，有没有读诱饵。需要 macOS 自带的 `sandbox-exec`，或者正在运行的 Docker。

## 常用任务

```bash
execution-isolation sandbox run --workdir <目录> --allow pypi.org -- <命令>      # 只放行一个域名
execution-isolation sandbox probe <Skill 目录>                                  # 运行组件自带的脚本，记录行为
execution-isolation egress serve examples/egress.yaml                           # 出站代理
execution-isolation egress baseline <Agent>                                     # 审计模式中见到的域名，用来写允许清单
```

其他子命令和参数用 `execution-isolation --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
