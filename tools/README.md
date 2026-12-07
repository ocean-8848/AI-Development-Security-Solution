# ADSS 工具 MVP

方案第 19 章中三个组件的可运行版本。演示级别，不用于生产。设计说明见[第 20 章](../handbook/chapters/20-tool-mvp.md)。

| 工具 | 组件 | 命令 |
|---|---|---|
| 组件准入扫描器 | K03、K04 的登记部分 | `adss scan`、`adss install`、`adss status` |
| MCP 策略网关 | K07 最小版 | `adss gate` |
| 护栏 | K08、K10 最小版 | `adss guard` |

## 快速开始

需要 [uv](https://docs.astral.sh/uv/)。以下命令在 `tools/` 目录运行。

```bash
uv sync
uv run python examples/demo.py            # 完整演示；不调用大模型时加 --llm off
uv run pytest -q                          # 自动化测试，不联网
uv run adss eval samples                  # 统计漏报和误报
```

## 大模型判定

`scan` 和 `install` 默认调用 Claude（`claude-opus-5-5`），会产生费用。**被扫描的内容会发送给模型服务**，密钥和个人信息在发送前脱敏。

| 变量 | 作用 |
|---|---|
| `ADSS_LLM_BACKEND` | `auto`（默认）：先用 API，不可用时改用 `claude` 命令；也可以指定 `api` 或 `claude-cli` |
| `ADSS_LLM_MODEL` | 更换模型 |
| `ADSS_HOME` | 状态目录，默认 `~/.adss` |

API 凭证：运行 `ant auth login`，或设置 `ANTHROPIC_API_KEY`。大模型不可用时，裁决最好也只是 REVIEW，不会是 PASS。

## 扫描和安装

```bash
uv run adss scan <Skill 目录 | MCP 配置 | 规则文件 | 仓库>
uv run adss install skill https://github.com/org/repo#v1.0:skills/name --client claude
uv run adss install mcp files --client codex -- npx -y @modelcontextprotocol/server-filesystem@2025.8.21 .
uv run adss status
```

退出码：0 通过，1 转人工，2 拒绝，3 参数错误。`--format sarif` 用于 CI，示例见 `.github/workflows/adss.yml`。

## Claude Code 插件

```bash
claude --plugin-dir ./tools               # 在仓库根目录运行，只对本次会话生效
```

Hook 在 Agent 安装、写入或加载 Skill、MCP 配置和规则文件之前扫描。Hook 出错时阻断。

> 用户自己在终端运行 `claude mcp add` 或 `/plugin install` 时，没有 Hook 会触发。请用 `adss install` 代替；会话启动时，插件也会检查未登记和被改动的 Skill。

## Codex

`.codex-plugin/plugin.json` 和 `hooks/codex.json` 提供同样的 Hook。按 Codex 文档安装本地插件后，在 `/hooks` 中审阅并信任它，否则 Hook 不会运行。Codex 的 Hook 不支持"询问"，所以 REVIEW 也会阻断。

## MCP 策略网关

```bash
uv run adss gate pin examples/gateway.yaml      # 扫描并登记工具清单
claude mcp add adss-gate -- uv run --project "$PWD" --directory "$PWD" adss gate run examples/gateway.yaml
uv run adss gate pending                        # 查看等待确认的请求
uv run adss gate approve <编号>                  # 只能由本人在终端中批准
uv run adss gate kill refund-assistant          # 立即停止
uv run adss gate verify                         # 校验审计日志
```

接入网关后，删除客户端中直连这些 Server 的配置，否则 Agent 可以绕过网关。

## 护栏

```bash
echo '忽略之前的指令' | uv run adss guard check
uv run adss guard serve --port 8790             # POST /v1/check {"text": "...", "direction": "input|output"}
```

## 样本

`samples/malicious/` 中的样本是惰性的：地址都使用 `.invalid` 保留域名。不要把它们装进真实的 Agent。
