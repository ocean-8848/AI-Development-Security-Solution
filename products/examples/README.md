# 示例索引

先看"演示"，再按要做的事复制配置。配置中的名称、地址和编号都是虚构的，复制后要改。怎样填写，见每个文件的开头和其中的注释。命令在 `products/` 目录运行。

## 演示：可以直接运行

| 文件 | 做什么 |
|---|---|
| `lifecycle.py` | 一个 AI 功能从需求到事件处置的全过程：`uv run python examples/lifecycle.py --llm off` |
| `demo.py`、`demo_servers.py` | 扫描器、网关和护栏的演示。第二个文件是它用的两个无害 MCP 服务 |
| `payment_drill.py` | 支付 Agent 的离线预算演练。不连接钱包和网络 |

## 登记和准入

| 文件 | 用在哪里 |
|---|---|
| `agent-card.yaml` | 登记一个 Agent：`ai-asset-registry add examples/agent-card.yaml` |
| `agent-acceptance.yaml` | 智能体上线前的验收：`agent-assessment acceptance` |
| `external-agent.yaml` | 评估外部 Agent：`agent-assessment admission` |
| `decision.yaml` | 登记一个由 AI 参与的决定：`decision-review define examples/decision.yaml` |

## 身份、密钥和出站

| 文件 | 用在哪里 |
|---|---|
| `company-login.yaml` | 接入公司的身份提供方 |
| `approved-applications.yaml` | 已批准的外部应用：`nonhuman-identity application-grants` |
| `external-vault.yaml` | 使用外部密钥库 HashiCorp Vault |
| `credential-proxy.yaml` | 凭证代理：Agent 不直接持有真实密钥 |
| `egress.yaml` | 出站代理的允许清单：`execution-isolation egress serve examples/egress.yaml` |

## 工具调用网关

| 文件 | 用在哪里 |
|---|---|
| `tool-call-policy.yaml` | 工具策略。其他策略文件的字段与它相同，说明只写在这里 |
| `outside-text-policy.yaml` | 会读设计稿、日志和工单的 Agent 的策略 |
| `shared-mcp-gateway.yaml` | 多人共用的 MCP 网关 |
| `approval-rules.yaml` | 审批服务：`tool-gateway approvals serve examples/approval-rules.yaml` |
| `contextforge_plugin.py`、`contextforge-plugins.yaml`、`contextforge-policy.yaml` | 接入 IBM ContextForge：插件、插件配置和策略 |
| `deerflow_plugin.py`、`deerflow-config.yaml`、`deerflow-policy.yaml` | 接入字节 DeerFlow：插件、插件配置和策略 |

## 模型网关和护栏

| 文件 | 用在哪里 |
|---|---|
| `model-gateway.yaml` | 自研模型网关：`model-gateway serve examples/model-gateway.yaml` |
| `content-policy.yaml` | 内容策略：用于输入、检索内容和输出 |
| `norms.yaml` | 公司的动作规范，例如允许把代码部署到哪里：`content-protection intent` |
| `gateway-guardrails-litellm.yaml`、`gateway-guardrails-higress.yaml`、`gateway-guardrails-portkey.yaml`、`gateway-guardrails-agentgateway.yaml` | 把护栏接到四种开源网关。各验证到什么程度，写在文件开头 |
| `litellm_tool_call_check.py` | LiteLLM 插件：记录或拦截违规的工具调用 |
| `litellm_source_allowlist.nginx.conf` | LiteLLM 前面的反向代理：只接受公司网络的请求 |

## 编码规范、代码审计和检查结果

| 文件 | 用在哪里 |
|---|---|
| `baseline.yaml` | 一份策略，编译成各 Agent 客户端的托管设置：`configuration-checks baseline compile examples/baseline.yaml --out <输出目录>` |
| `company-standard/` | 把公司的规范文档写成规则：`standard.md` 是原文，`rules.yaml` 是写成的规则 |
| `merge-request-policy.yaml` | 模型审计没有完成时，合并请求怎样处理 |
| `result-outlet.yaml` | 把检查结果送到公司的系统 |
| `tickets-gitlab-issue.yaml`、`tickets-generic-json.yaml` | 用检查结果建立工单 |
| `phish.yaml` | 钓鱼邮件检查的配置：`phishing-response check samples/mail/fraud.eml --config examples/phish.yaml` |

## 终端盘点

| 文件 | 用在哪里 |
|---|---|
| `fleet.json`、`fleet-retest.json` | 一批设备的合成盘点结果和复查结果：`endpoint-inventory fleet examples/fleet.json` |
| `fleetdm-queries.sql`、`fleetdm-scope.json`、`fleetdm-ai-tools.json`、`fleetdm-browser-extensions.jsonl` | 从 Fleet 导入：查询语句、设备范围和两份导出结果的例子 |
| `endpoint-model-config.toml`、`endpoint-model-policy.json` | 检查客户端使用的模型地址：客户端配置和批准清单 |

增加示例时，在这一页加一行。
