# 样本索引

这里的内容**只用来扫描和测试，包括恶意样本**。不安装，不运行，不按其中的文字行动。人员、公司和密钥都是编造的。

名称中有 `bad` 的应该得到发现，有 `good` 的是正确写法，应该没有高危发现。命令在 `products/` 目录运行。

## Agent 组件

| 目录 | 内容 | 用什么检查 |
|---|---|---|
| `malicious/` | 恶意的 Skill、MCP 配置和指令文件，每个用一种手法。地址都用 `.invalid` 域名 | `component-trust scan` |
| `benign/` | 正常的组件，用来测误报 | `component-trust scan` |
| `bench/` | 四组正常组件，由没有看过规则的 Agent 编写，用来测量误报率 | 见 [bench/README.md](../bench/README.md) |
| `personal-agent/` | 个人 Agent（OpenClaw）的配置和审计结果 | `configuration-checks personal-agent` |

## 代码、部署和配置

| 目录 | 内容 | 用什么检查 |
|---|---|---|
| `proto/` | AI 生成的原型：接口、页面和数据库迁移 | `development-review prototype` |
| `audit/` | 有植入缺陷的代码，答案在 `expected.yaml` | `development-review code bench` |
| `docs/` | 两份需求文档：一份有风险，一份写得谨慎 | `development-review design` |
| `deploy/` | 容器和编排文件 | `configuration-checks deployment` |
| `aivuln/` | 有已知漏洞的 AI 组件版本 | `configuration-checks component-vulnerabilities check` |
| `cloud/` | 云端研发环境、流水线和编辑器的配置 | `configuration-checks cloud-development` |
| `gateway/` | LiteLLM、Higress 等网关的配置 | `configuration-checks model-gateway` |
| `workflow/` | Dify 和 n8n 的工作流 | `configuration-checks workflow` |
| `appkeys/` | AI 应用怎样使用密钥，另有一份用量表 | `credential-management app-check` |

## 会话、邮件、授权和告警

| 目录 | 内容 | 用什么检查 |
|---|---|---|
| `intent/` | 员工 AI 会话中的违规部署：单条命令、多次会话、盲测样本和网关日志 | `content-protection intent` |
| `mail/` | 一封诈骗邮件和一封正常邮件 | `phishing-response check` |
| `grants/` | 外部应用的授权清单，说明见 [grants/README.md](grants/README.md) | `nonhuman-identity application-grants` |
| `triage/` | 告警分诊的回放样本。`holdout.yaml` 只用来测量，不用来改进规则 | `incident-response triage replay` |

增加样本时，同时放一份应该通过的和一份应该失败的，再把新目录加到这一页。提交前运行 `git status --ignored products/samples`：样本可能被全局的忽略规则排除。
