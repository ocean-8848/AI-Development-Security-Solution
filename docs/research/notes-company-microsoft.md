# 微软：AI 基础设施、安全产品和我们的差距

> 调研快照，截至 2026-12-26，不再更新。

调研日期：2026-12-26。

**标记**
- 没有标记：打开了原文。`learn.microsoft.com`、`arxiv.org` 被本环境的网络规则阻止。微软把一部分文档的源文件公开在 GitHub，我读的是这些源文件和代码。
- 〔二手〕：只看到搜索摘要。〔自报〕：厂商自己的数字。
- "预览"表示微软自己写明还没有正式发布。

**文档源文件的地址**
- `ENTRA/` = https://github.com/MicrosoftDocs/entra-docs/blob/main/docs/ （读取的提交：2026-12-23）
- `AZURE/` = https://github.com/MicrosoftDocs/azure-docs/blob/main/articles/ （2026-12-24）
- `WIN/` = https://github.com/MicrosoftDocs/windows-ai-docs/blob/main/docs/ （2026-12-07）

## 1. 基础设施

| 层 | 名称 | 一句话 | 状态 | 来源 |
|---|---|---|---|---|
| 模型平台 | Microsoft Foundry | 部署模型和 Agent | — | 〔二手〕 https://learn.microsoft.com/azure/foundry/control-plane/overview |
| 模型平台的管理面 | Foundry Control Plane | 统一查看和管理 Agent、模型、工具。Foundry 之外的 Agent 要经过 AI 网关（API Management）注册。摘要说护栏只对 Foundry Agent Service 中的 Agent 有效，这一页可能已过时 | 没有找到正式发布日期 | 〔二手〕 同上；https://azure.microsoft.com/en-us/products/ai-foundry/control-plane |
| 模型网关 | API Management 的 AI 网关 | 支持 OpenAI、Anthropic、Vertex 三种接口。有令牌限额、语义缓存、负载均衡、熔断、内容安全、令牌指标和提示日志 | 可用；部分功能预览 | `AZURE/api-management/genai-gateway-capabilities.md`（2026-05） |
| 模型网关 | API Management 的 AI Gateway 层级 | 专为 AI 的新层级：模型别名、合并多个 MCP 后端、工具威胁防护 | 预览 | `AZURE/ai-gateway/concepts.md`（2026-10） |
| 网络侧 AI 网关 | Global Secure Access | 员工和 Agent 的上网代理。解密 TLS 后检查提示和 MCP | 部分预览 | `ENTRA/global-secure-access/` |
| 开源 MCP 网关 | microsoft/mcp-gateway | Kubernetes 中的 MCP 反向代理：路由、鉴权、部署和下线 Server。它不检查工具内容 | 开源 | https://github.com/microsoft/mcp-gateway |
| MCP 和 Skill 登记 | Azure API Center | 登记 MCP、Skill、插件和 Agent。可以作为 Claude Code 和 Copilot CLI 的插件市场。市场地址目前只支持匿名访问 | 可用 | `AZURE/api-center/register-discover-skills.md`（2026-05）；`enable-api-center-plugin-marketplace.md`（2026-09） |
| Agent 总登记 | Agent 365 | 所有 Agent 的清单和控制面。Entra 的登记功能并入这里 | 2026-05-01 正式发布，每用户每月 15 美元〔二手〕 | `ENTRA/agent-id/agent-registry-convergence.md`（2026-04）；〔二手〕 https://techcommunity.microsoft.com/blog/microsoft_365blog/microsoft-365-e7-and-agent-365-are-now-generally-available/4516295 |
| Agent 框架 | microsoft/agent-framework | 开源 SDK，Python 包 1.29.0（2026-12）。其中有信息流控制模块 | 开源 | https://github.com/microsoft/agent-framework |
| 端上运行环境 | Windows 的 Agent 会话和 MCP 登记（ODR） | 打包的 MCP Server 用单独的系统账号，在单独的会话中运行 | 预览 | `WIN/mcp/overview.md`（2025-12）；`WIN/mcp/servers/mcp-containment.md`（2025-11） |
| 身份 | Entra Agent ID | 给 Agent 的专用身份、令牌和生命周期 | 正式发布 | `ENTRA/agent-id/whats-new-agent-id.md`（2026-12） |
| 观测 | OpenTelemetry 发行版 | Agent 365 的观测包已经移到这里 | 开源 | https://github.com/microsoft/Agent365-python （README） |

## 2. 安全产品与能力

### 2.1 网关和网络

| 名称 | 具体做什么 | 在哪里拦截 | 开源 | 来源 |
|---|---|---|---|---|
| `llm-content-safety` 策略 | 把提示或回答送到 Azure AI Content Safety。命中就返回 403。也能检查 MCP 和 A2A | 模型网关 | 否 | `AZURE/api-management/llm-content-safety-policy.md`（2026-08） |
| 工具威胁防护（预览） | 调用前检查工具名和参数，调用后检查结果，由 Defender 和 Purview 判断。阻断模式下判断失败就不放行。调用后的拒绝不能撤销已经发生的动作。只支持带用户令牌的调用 | AI Gateway | 否 | `AZURE/ai-gateway/policy-tool-threat.md`（2026-09） |
| Agent 365 停用工具（预览） | 管理员在一处停用一个 MCP 或一个工具，由网关执行。拒绝以 `isError` 返回，文字写明"不要重试"。前提是 Agent 已改用网关地址 | AI Gateway | 否 | `AZURE/api-management/agent-365.md`（2026-09） |
| 网络层提示注入防护 | 解密 TLS，从 JSON 中取出提示并检查。只看文字，不看文件。超过 64,000 个字符的部分截断 | 上网代理 | 否 | `ENTRA/global-secure-access/how-to-ai-prompt-injection-protection.md`（2026-08） |
| MCP 防火墙（预览） | 按 Server、工具、资源、协议版本和本地 Agent 类型放行或拒绝。看不到 stdio 和本机 MCP，不检查 JSON-RPC 批量请求 | 上网代理 | 否 | `ENTRA/global-secure-access/how-to-configure-mcp-firewall.md`（2026-12） |
| 发现 Agent 和 MCP（预览） | MCP 按协议特征识别，不靠应用目录。没有登记的自制 Agent 按流量行为识别 | 上网代理 | 否 | `concept-ai-agent-discovery.md`、`concept-mcp-server-discovery.md`（2026-12） |
| Azure Firewall AI Security（预览） | 防火墙附加功能：提示威胁检测、恶意文件、网络 DLP | 网络出口 | 否 | `AZURE/firewall/ai-security-concepts.md`（2026-11） |

### 2.2 护栏

| 名称 | 具体做什么 | 状态 | 来源 |
|---|---|---|---|
| Prompt Shields | 分类器。识别用户越狱和文档中的注入 | 可用 | 〔二手〕 https://learn.microsoft.com/en-us/azure/ai-services/content-safety/quickstart-jailbreak |
| Spotlighting | 改写不可信文档的格式，让模型降低对它的信任。摘要提到 Base64 编码。默认关闭，会增加令牌 | 预览 | 〔二手〕 https://learn.microsoft.com/azure/ai-services/openai/concepts/content-filter-prompt-shields |
| Task Adherence | 判断工具调用是否偏离用户的意图。可以拦截或转人工 | 预览 | 〔二手〕 https://learn.microsoft.com/th-th/azure/foundry/guardrails/task-adherence |
| 四个检查点 | 用户输入、工具调用、工具返回、输出。每个点约增加 50–100 毫秒〔自报〕 | Agent 部分预览 | 〔二手〕 https://learn.microsoft.com/azure/foundry/guardrails/intervention-points |

反面证据：独立论文 [LogJack](https://arxiv.org/abs/2604.15368)（2026-04）用 42 条日志注入样本测试，Azure Prompt Shield 只检出 32 条中的 1 条。这一条只读过论文摘要。**结论：护栏是信号，不是边界。**

### 2.3 身份和风险

| 名称 | 具体做什么 | 来源 |
|---|---|---|
| Entra Agent ID | 令牌写明 Agent 和它的类型。支持代表用户、自主运行、Agent 自己的账号三种方式 | `ENTRA/agent-id/agent-token-claims.md`（2026-11） |
| 高权限黑名单 | Agent 不能得到全局管理员、特权角色管理员、用户管理员等角色。管理员同意也不行 | `ENTRA/agent-id/authorization-agent-id.md`（2026-11） |
| 责任人（sponsor） | 每个 Agent 必须有业务责任人。责任人调岗或离职时，工作流把责任转给他的上级 | `agent-owners-sponsors-managers.md`（2026-04）；`ENTRA/id-governance/agent-sponsor-tasks.md`（2025-10） |
| 动态 Agent 风险（预览） | 合成三项：暴露面、影响范围、运行时告警。重复告警不累加；旧告警的作用逐渐减弱。**只有配置问题时最高为中**；升到"高"要有中级以上的运行时风险，或人工确认失陷 | `ENTRA/includes/dynamic-agent-risk-how-it-works.md`（2026-12） |
| Agent 的条件访问 | 签发或刷新令牌时检查风险。高风险的 Agent 拿不到令牌 | `ENTRA/identity/conditional-access/agent-id.md`（2026-11） |

动态风险需要 Microsoft 365 E7（`ENTRA/id-protection/concept-risky-agents.md`，2026-12）。它不支持微软云之外的云端 Agent。

### 2.4 Defender、Purview、Security Copilot

| 名称 | 具体做什么 | 来源 |
|---|---|---|
| Defender 的 AI 威胁防护和 AI-SPM | 发现 AI 资产、分析攻击路径、对 Agent 告警。Copilot Studio 能实时拦截工具调用；Foundry Agent 只有近实时告警。2026-07-01 起，这两类 Agent 的安全能力需要 Agent 365 许可 | 〔二手〕 https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/transition-agent-security-to-agent-365 |
| Defender 端点的 Agent 运行时防护（预览） | 发现本机 Agent，检查提示和工具调用 | [微软文档](https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview) |
| Purview DSPM（新版预览） | 合并数据安全态势和 AI 态势。对 Foundry 的提示做实时 DLP。第三方 Agent 只进清单，没有风险分级 | 〔二手〕 https://learn.microsoft.com/purview/whats-new ；https://mc.merill.net/message/MC1304291 |
| Security Copilot | 随 Microsoft 365 E5 提供，每 1000 个用户每月 400 SCU（2025-11） | 〔二手〕 https://www.microsoft.com/en-us/security/blog/2025/11/18/agents-built-into-your-workflow-get-security-copilot-with-microsoft-365-e5/ |
| Perception | 安全运营的多 Agent 系统，高影响动作由人批准。2026-11 正式发布 | 〔二手〕 https://microsoft.com/en-us/security/blog/2026/11/17/security-for-the-agentic-era-powered-by-microsoft-perception |

### 2.5 开源项目（读了代码或仓库文档）

**FIDES（信息流控制）**
- 论文教程：https://github.com/microsoft/fides ，最后提交 2025-05。
- 可用的实现在 Agent Framework 的 [`security.py`](https://github.com/microsoft/agent-framework/blob/main/python/packages/core/agent_framework/security.py)，约 6,850 行，标为实验功能。读取的提交：2026-12-21。
- 每段内容有**两个**标签：完整性（可信、不可信）和**机密性**（公开、私有、属于某些用户）。合并时取最严格的。
- 去向工具声明 `max_allowed_confidentiality`。会话的机密性更高时，调用被拦截。属于用户的数据还要求来源用户是接收者的子集。
- 不可信的返回内容**不进入上下文**，只留一个变量编号。`quarantined_llm` 在没有工具的情况下处理它。所以主会话不被污染。
- 读取原文用 `inspect_variable`，读取后会话变为不可信。
- 远程 MCP 可以在 `_meta.ifc` 中返回标签。默认只能让规则更严，不能放宽。
- 论文说在 AgentDojo 上，启用策略后拦住全部注入；用推理模型时，完成的任务平均比基础规划器多约 16%〔二手〕〔自报〕 https://arxiv.org/abs/2505.23643
- 局限：标签要由开发者写；多一次模型调用；标签错了就失效。

**Agent Governance Toolkit（AGT）**
- https://github.com/microsoft/agent-governance-toolkit ，MIT。PyPI 4.1.0（2026-06）；仓库更新日志中有 5.0.0。读取的提交：2026-12-22。
- 内容：策略引擎（YAML、Rego、Cedar）、MCP 安全网关规范、身份、哈希链审计、Kill Switch、影子 Agent 发现、Claude Code 插件。
- 它的 [`LIMITATIONS.md`](https://github.com/microsoft/agent-governance-toolkit/blob/main/docs/LIMITATIONS.md) 写明不做的事：看不出"逐个允许的动作"连成的泄露；不跟踪检索内容的数据等级；没有加载策略时默认放行。
- 策略引擎有机密性标签库（[`ifc-label-flow.md`](https://github.com/microsoft/agent-governance-toolkit/blob/main/policy-engine/docs/ifc-label-flow.md)）。它不保存标签，由接入方跟踪。
- 对我们：大部分功能 K03、K04、K07、K16 已有。**可以借用的是它的标签格式，不是它的网关。**

**PyRIT**：https://github.com/microsoft/PyRIT ，1.2.1（2026-11）。`executor/attack/multi_turn/` 有 Crescendo、PAIR、TAP 等多轮攻击，另有间接注入流程和命令行扫描器。

**RAMPART**：https://github.com/microsoft/RAMPART ，0.1.0（2026-05）。用 pytest 写 Agent 安全测试。按"工具有没有被调用、有没有副作用"判定，支持重复多次并设通过率门槛。底层可以接 PyRIT。

### 2.6 Windows 的 Agent 隔离

- MCP Server 用单独的 Agent 账号，在单独的会话运行。默认读不到用户的文件、注册表和凭证。
- 限制：只支持有包身份的 exe。`.mcpb` 包不能隔离运行。文件授权给**宿主应用**，不是给单个 Server：同意一个，同一宿主的其他 Server 也能读。被隔离的 Server 仍能上网。
- 来源：`WIN/mcp/servers/mcp-containment.md`（2025-11）。

## 3. 差距表

"我们的局限"引自 P01–P06。"实测"是我在草稿目录中用本仓库的 `gate.py` 运行的结果，没有改动仓库。

| 能力 | 谁有 | 我们 | 做到多少 | 值得做 MVP 吗 | 能离线测试的最小版本 |
|---|---|---|---|---|---|
| 会话的**机密性**跟踪和去向限制 | FIDES、AGT 标签库 | K07 只有信任等级 | **没有**。`ToolPolicy` 只有 `risk` 和 `result_trust`。参数检查只认 L4，只在 R2 时运行。实测见第 4 节 | **是** | 工具加 `result_level` 和 `max_level`；会话取最高值；超过就拒绝或转人工，确认界面显示原因 |
| 不可信内容隔离为变量，由无工具的模型处理 | FIDES | K07、K09 | **没有**。K07 的"引入的风险"写着："污点规则会连正常回复一起拒绝" | **是** | 返回内容存为 `var_x`；只允许取固定结构的字段；用假模型测试 |
| Agent 综合风险分，并影响令牌 | Entra 动态风险、条件访问 | K01、K02、K12、K16、K17 | 各有一块，没有合成。K02 只汇总检查发现；K12 签发时不看告警 | **是** | 只读现有的表，算三项，K12 对高风险拒绝签发 |
| 责任人离职后停止 Agent，并转交责任 | Entra sponsor 工作流 | K12 | 局限："负责人离职后，服务身份仍能取得令牌，只在 `id stale` 中列出" | **是**，改动很小 | `issue()` 检查责任人；加宽限期和转交命令 |
| 多轮攻击和间接注入测试 | PyRIT、RAMPART | K05 | 局限："探针少；没有多轮攻击；不能代替人工红队" | **是，但用适配器** | 把 K07 或模型包成 PyRIT 目标；离线用按剧本回答的假模型 |
| 判断工具调用是否偏离用户任务 | Task Adherence | K08 `intent` | 只对照公司规范，不对照用户的任务 | 暂不。它是模型判断，会误判，微软也还在预览 | 只记录不拦截；先用标注样本测误报 |
| 编码式 Spotlighting | Prompt Shields | K09 随机标记 | 有分隔，没有编码或逐词标记 | 否。只是降低概率 | 作为 K05 的一个对照组 |
| 工具调用前后检查 | AI Gateway | K07、K08 | 已有 | 否，不是差距 | — |
| 停用单个工具，并告诉模型不要重试 | Agent 365 | K07 | 有白名单和按 Agent 停止。没有查到按工具的即时停用命令 | 可以顺手做 | 状态表加一行；测试拒绝 |
| 令牌限额、备用模型、别名 | API Management | K06 | 已有。K06 的说明写着"没有租户、IP、费用和告警" | 否 | — |
| 语义缓存 | API Management | 没有 | 没有 | 否。省钱，但会带来跨用户串答的风险 | — |
| 网络层 MCP 防火墙 | Global Secure Access | K15、`mcphub bypass` | K15 局限："不解密 TLS，看不到内容" | 否。需要终端代理和证书下发，应该采购 | — |
| 按行为识别自制 Agent | Global Secure Access | K02 | 局限："目录只有常见的 AI 服务" | 可做，价值中等 | 导入代理日志；同一设备既访问模型接口又访问 MCP 路径时列为"未分类 Agent" |
| MCP 和 Skill 登记 | API Center | K04 | 已有。K04 还有扫描和签名；API Center 的登记页没有提到安全扫描 | 否 | — |
| 每个 MCP 一个系统账号 | Windows Agent 会话 | K14 | 有沙箱，没有按 Server 的账号隔离 | 否。依赖操作系统 | 可在 K31 中加一条检查 |
| 数据态势（全量发现、过度共享） | Purview DSPM | K09、K10 | 只覆盖登记的内容 | 否。依赖办公套件的数据，应该采购 | — |
| 安全运营 Agent | Security Copilot、Perception | K16 `triage` | 有四类告警分诊 | 否 | — |

## 4. 最值得做的差距（排序）

**1. K07 增加机密性流向控制。** 价值最高，改动小。
- 现在的矩阵回答"谁影响了这次调用"，不回答"这次调用会带走什么"。
- 实测：会话先读 R1 的工资（信任等级 T2），再调用 R0 的 `web.search`，参数是改写过的工资信息。结果是 `allow`。改用 R2 的 `chat.post`，结果是转人工，理由只有 `T2 × R2`，审批人看不到会话读过机密数据。
- 其他产品不能完全补上。K10 局限："找不到用自己的话复述的内容"。K15 只看域名。K16 的 UC-02（读取敏感数据后向外发送）最接近，但它是事后批处理，第一步要求命中个人信息、密钥或 RAG 的 L3，第二步要求 R2 以上，所以按规则看不到这个例子。
- 公平地说：把外部搜索定为更高的 R 级能减轻，但每个配置都要人想到。标签让它成为默认规则。
- 最小版本：`result_level`（L1–L4）、`max_level`、会话最高值。没有写 `result_level` 时按严格处理。接收 `_meta.ifc`，只能更严。
- 失败测试：去掉会话标签后，"读 L3 再搜索外网"必须从拒绝变成放行。反例测试：读 L1 再搜索，必须放行。

**2. 隔离变量和无工具模型。** 它解决我们自己写明的难题：读过一封邮件后，整个会话什么都不能做。
- 做法：T4 内容不进入主会话，主会话只拿到编号。无工具模型只能返回枚举、数字、日期这类固定字段。
- 注意：FIDES 把隔离模型的结果仍标为不可信并隐藏。我们若让固定字段进入主会话，必须写明这是取舍：枚举值也能影响决定，不能因此放行 R3。
- 依赖第 1 项的标签。先做第 1 项。

**3. Agent 综合风险分，并接到令牌签发。** 数据都在库里，只差合成。
- 暴露面取自 K01 的缺口和 K13、K31 的发现。影响范围取自 K12 的授权。运行时取自 K16 的告警。
- 照搬两条好规则：只有配置问题时最高为"中"；重复告警不累加。它们能减少误停业务。
- 输出要能解释：列出每一项原因，不只给一个数字。

**4. 责任人离职后停止签发，并提供转交。** 最便宜的一项。它直接消除 K12 写明的一条局限。建议给宽限期，避免业务突然中断。

**5. 用 PyRIT 适配器补多轮攻击。** 不自己写攻击算法。只写"把 K06、K07 当作目标"的适配器，再按 RAMPART 的做法加重复次数和通过率门槛。它也能向开源社区贡献。

**不是差距的名字：** Agent 365 登记（K01、K02、K04）、工具威胁防护（K07、K08）、AGT 的 MCP 网关（K03、K07）、API Management 限额（K06）。我们缺的是规模、界面和与身份目录的对接，不是机制。

## 5. 没有找到 / 没有验证

- 没有打开：`learn.microsoft.com`、微软安全博客、Tech Community、arXiv。所以 Foundry 护栏、Task Adherence、Spotlighting、Defender、Purview、Security Copilot 和 Perception 都是〔二手〕。引用前要人工打开原文。
- 没有找到 Windows Agent 工作区在 2026 年正式发布的证据。读到的文档日期是 2025 年 8 至 12 月，可能已过时。
- 没有找到 Task Adherence 的公开准确率。没有找到 Purview `processContent` 接口的说明。
- 没有找到 AGT 在真实攻击下的独立测试。
- FIDES 文档说 GitHub 的 MCP Server 能返回 `_meta.ifc`。我查了该仓库的 README 和四个文档，没有找到说明，没有验证。
- 没有运行 FIDES、AGT、PyRIT 和 RAMPART，只读了代码和文档。
- 实测只用了自编的最小策略，没有真实模型。没有运行本仓库的测试套件。
