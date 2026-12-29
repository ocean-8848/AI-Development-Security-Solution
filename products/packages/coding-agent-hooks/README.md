# 编码 Agent 的 Hook `coding-agent-hooks`

Claude Code 和 Codex 在动作执行前后调用它：检查命令、扫描要安装的组件、按规范检查写完的代码。

<!-- sync:tool -->
演示级别，不用于生产。每个命令能做到什么、不能做什么，见产品说明。

| 命令 | 做什么 | 产品说明和局限 |
|---|---|---|
| `coding-agent-hooks` | 供 Claude Code 和 Codex 调用 | [公共入口](../../../handbook/content/capabilities/P00-overview.md#37-公共入口) |

## 单独安装

需要 [uv](https://docs.astral.sh/uv/)。在 `products/` 目录运行，本页的其他命令也在这里运行：

```bash
uv venv
source .venv/bin/activate      # 先激活，才不会装进别的 Python 环境
uv pip install ./packages/coding-agent-hooks
```

已经用 `uv sync` 装齐全部工具时，不做这一步，在本页的命令前加 `uv run`。

可选的工具写在方括号中，例如 `uv pip install "./packages/coding-agent-hooks[scanner]"`：

| 方括号中的名称 | 安装的工具 | 用在哪里 |
|---|---|---|
| `scanner` | [`component-trust`](../component-trust/README.md) | 扫描将要安装、写入或使用的 Skill 和 MCP；没有它时，这些操作被阻断 |

[退出码](../../README.md#退出码和报错)、[状态目录](../../README.md#状态目录)和[大模型的变量](../../README.md#大模型判定)对全部工具相同。
<!-- /sync -->

## 第一条命令

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf ~/.adss"}}' | coding-agent-hooks --client claude
```

预期退出码是 0，输出中有 `"permissionDecision": "deny"`。这条命令只把事件交给 Hook 判断，不执行 `rm`。

## 常用任务

### Claude Code 插件

```bash
claude --plugin-dir ./products               # 在仓库根目录运行，只对本次会话生效
```

Hook 在 Agent 安装、写入或加载 Skill、MCP 配置和规则文件之前扫描。这一步出错时阻断。

Agent 写完代码后，Hook 按安全编码规范检查，把违反的规则告诉 Agent，让它修改。Agent 结束前再检查一次全部改动，同一条发现只提醒一次。这两步出错时不阻断，因为合并请求还会检查。

企业统一安装：把 `.claude-plugin/marketplace.json` 放进公司的 Git 仓库，在 `examples/baseline.yaml` 的 `plugins` 中填写地址，再运行 `configuration-checks baseline compile <基线文件> --out <输出目录>`。生成的托管设置会登记市场并强制启用插件。

| Skill | 用途 |
|---|---|
| `skills/component-scan/` | 指导 Agent 使用准入扫描器 |
| `skills/business-logic-audit/` | 示例：公司自己的审计 Skill，用 `merge-request run --skill` 加载 |
| `skills/secure-review/` | 评审代码变更：Agent 找问题，另一个子 Agent 反驳，`scripts/check_review.py` 核对引文和覆盖。方法见[第 25 章](../../../handbook/content/solution/ai-for-security/25-ai-for-code-security.md) 3.3 |

> 用户自己在终端运行 `claude mcp add` 或 `/plugin install` 时，没有 Hook 会触发。请用 `component-trust install` 代替；会话启动时，插件也会检查未登记和被改动的 Skill。

### Codex

`.codex-plugin/plugin.json` 和 `hooks/codex.json` 提供同样的 Hook。按 Codex 文档安装本地插件后，在 `/hooks` 中审阅并信任它，否则 Hook 不会运行。Codex 的 Hook 不支持"询问"，所以 REVIEW 也会阻断。

### 误报和事件

```bash
coding-agent-hooks --dispute <编号> --note <为什么是误报>     # 编号在拦截的提示中；由本人在自己的终端运行
coding-agent-hooks --status                                  # 事件送到哪里，还有多少没有送到
```

### 变量

| 变量 | 作用 |
|---|---|
| `ADSS_GENERATED_CODE` | Hook 发现恶意代码时：`observe`（默认）只记录，`enforce` 拒绝 |
| `HOOK_ON_FAULT` | Hook 自己出错，或者调用的事件缺少字段、不能判断时：`block`（默认）阻断，`ask` 由本人决定（Codex 不能询问，按阻断处理），`continue` 按客户端自己的权限继续并提示。用基线文件的 `hook_on_fault` 下发 |
| `TOOL_CALL_NORMS` | Hook 使用的动作规范文件，例子是 `examples/norms.yaml`。没有设置时，只记录看不出目标的动作。用基线文件的 `tool_call_norms` 下发给 Claude Code；Codex 由设备管理另外设置 |

其他子命令和参数用 `coding-agent-hooks --help` 查看。全部工具见 [`products/README.md`](../../README.md)。
