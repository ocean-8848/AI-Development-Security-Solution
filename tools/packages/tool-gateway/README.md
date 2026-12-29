# MCP 策略网关 `tool-gateway`

放在 Agent 和 MCP Server 之间：每次工具调用按来源的信任等级和操作的风险决定放行、确认或拒绝，并写审计日志。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `tool-gateway policy` | 网关的登记、审批、停止和审计 | [Agent 工具策略网关（K07）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k07) |
| `tool-gateway mcp` | 启动 MCP 策略网关，供客户端连接 | [Agent 工具策略网关（K07）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k07) |
| `tool-gateway shared-mcp` | 多人共用的 MCP 网关：公司统一登录，按角色可见，每次调用换取下游令牌 | [Agent 工具策略网关（K07）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k07) |
| `tool-gateway approvals` | 审批服务：登录后在网页上批准或拒绝，并通知聊天机器人 | [Agent 工具策略网关（K07）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k07) |
| `tool-gateway platform-decisions` | 在其他 Agent 平台中使用网关裁决 | [Agent 工具策略网关（K07）](../../../handbook/content/capabilities/runtime/P04-runtime.md#k07) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/tool-gateway
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

一起安装的工具：

| 工具 | 为什么需要 |
|---|---|
| [`component-trust`](../component-trust/README.md) | 登记工具清单之前必须扫描 |
| [`credential-management`](../credential-management/README.md) | 下游的密钥只在密钥库中 |

可选的工具写在方括号中，例如 `uv pip install "./packages/tool-gateway[identity]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `identity` | [`nonhuman-identity`](../nonhuman-identity/README.md) | shared-mcp：核对公司登录和换取令牌 |

写有 `--by <人员>` 的命令要本人在终端登录。先用 [`reviewer-directory`](../reviewer-directory/README.md) 登记人员。

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
tool-gateway policy verify
```

预期退出码是 0，写明审计日志的条数和"链条完整"。

## 常用任务

### 接入一个客户端

```bash
tool-gateway policy pin examples/tool-call-policy.yaml   # 扫描并登记工具清单
claude mcp add adss-gate -- uv run --project "$PWD" --directory "$PWD" tool-gateway mcp serve examples/tool-call-policy.yaml
tool-gateway policy pending                              # 查看等待确认的请求
tool-gateway policy approve <编号>                       # 只能由本人在终端中批准
tool-gateway policy drills                               # 审批人拦住了多少测试请求
tool-gateway policy kill refund-assistant                # 立即停止
tool-gateway policy verify                               # 校验审计日志：链条，以及上次校验时的最后一条还在不在
```

接入网关后，删除客户端中直连这些 Server 的配置，否则 Agent 可以绕过网关。

策略中的 `drills` 让网关在真正的确认请求之前，有时先显示一条应该拒绝的测试请求。审批人回答后立即看到结果。测试请求永远不会执行，记录中没有审批人的姓名。启用前先告知审批人会有测试。少于 10 条结果时，报告不下结论；明确低于下限时退出码为 1。

### 审批网页和多人共用

```bash
tool-gateway approvals serve examples/approval-rules.yaml      # 登录后在网页上批准或拒绝
tool-gateway shared-mcp --help                                 # 多人共用的网关，使用公司登录
```

多人网关的部署见[部署目录](../../deploy/README.md)。

其他子命令和参数用 `tool-gateway --help` 查看。全部工具见 [`tools/README.md`](../../README.md)。
