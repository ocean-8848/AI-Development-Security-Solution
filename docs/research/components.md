# 组件调研：K01 至 K34

标记的含义见[调研资料](README.md)第 1 节。命令和测试结果见[产品总览](../../handbook/content/products/P00-overview.md)。"不采用"说明 MVP 主动放弃的能力，企业可以用采购产品补上。

## 1. 治理、人员和业务

| 组件 | 参考产品 | 借鉴 | 不采用 |
|---|---|---|---|
| K01 AI 资产与准入平台 | ServiceNow AI Control Tower、Credo AI、OneTrust〔二手〕；[VerifyWise](https://github.com/verifywise-ai/verifywise)（源码可见，VCEL 1.1） | 生命周期状态；答案决定等级和批准人；只追加的变更记录；读取 [nuclei](https://github.com/projectdiscovery/nuclei) 和 [httpx](https://github.com/projectdiscovery/httpx)（都是 MIT）的结果，与资产清单比较 | 法规条文库、多租户、审批界面；自己扫描公网 |
| K02 影子 AI 发现 | [Defender for Cloud Apps](https://learn.microsoft.com/en-us/defender-cloud-apps/set-up-cloud-discovery)（31,000 多个应用、90 多个风险因素〔自报〕）；[Fleet](https://github.com/fleetdm/fleet) 的 [`ai_tools` 表](https://github.com/fleetdm/fleet/blob/main/schema/tables/ai_tools.yml)（2026 年 12 月查阅；`ee/` 目录另有许可证） | 导入代理日志；应用目录；批准和禁止两种状态；导入 Fleet 导出的文件，查 Windows 电脑和浏览器扩展 | 大型应用目录；在线阻断。MVP 的目录只有常见 AI 服务。不连接 Fleet 的 API，不采用它给出的风险标记 |
| K18 决策记录与质检 | Evidently | 漂移指标；PSI 0.1 和 0.25 只是经验值，阈值可配置 | 图表和模型训练监控 |
| K19 AI 内容标识 | GB 45438-2025（[云厂商说明](https://help.aliyun.com)〔二手〕）；C2PA | 显式标识用词；隐式 `AIGC` 字段；签名绑定内容 | 完整 C2PA 清单、音频和视频 |
| K21 反钓鱼分析与上报 | 邮件安全网关；NIST Phish Scale（TN 2276） | 用难度解释点击率；上报率比点击率重要 | 收发邮件。演练只生成文件 |
| K22 带外核验 | [FBI/IC3 建议](https://www.ic3.gov/PSA/2023/PSA230324)；CISA AA23-320A | 回拨已登记的号码，不用请求中的号码；双人复核 | 语音和视频的深度伪造识别。它不可靠，流程不应依赖它 |

法规背景：欧盟 AI 法案第 50 条从 2026-08-02 起适用，机器可读标识的宽限期到 2026-12-02。附件三的高风险义务推迟到 2027-12-02〔二手〕。个人信息保护法第 24 条规定自动化决策的说明和拒绝权。

## 2. 产研流程

| 组件 | 参考产品 | 借鉴 | 不采用 |
|---|---|---|---|
| K20 AI 代码审计工作台 | claude-code-security-review（MIT）；Semgrep Assistant（一致率 96%〔自报〕）；[AIxCC](https://www.darpa.mil/news/2025/aixcc-results)（决赛发现 63 个植入漏洞中的 54 个，修复 43 个） | 发现必须附证明；多模型交叉；人工签字；用已知答案测精确率和召回率。合并请求审计借鉴 GitLab 的[提交状态](https://docs.gitlab.com/api/commits/)、讨论和[代码质量报告](https://docs.gitlab.com/ci/testing/code_quality/) | 自动修复；模糊测试。[外部状态检查](https://docs.gitlab.com/user/project/merge_requests/status_checks/)只有旗舰版可用，没有做 |
| K23 AI 变更安全闸门 | [Copilot Agent 的限制](https://docs.github.com/en/copilot/concepts/agents/coding-agent/risks-and-mitigations)；Linux 内核的 `Assisted-by` 标注 | 发起人不能批准自己的变更；AI 不能签署 `Signed-off-by`；检查测试弱化和新依赖 | 代码平台集成。MVP 读取本地差异 |
| K24 需求与设计安全评审 | STRIDE-GPT（MIT）；AWS Threat Composer（Apache-2.0） | 从文档提取事实，再由规则定级 | 让模型直接给等级。等级由固定规则计算，模型只提取事实 |
| K25 原型与生成应用检查 | Semgrep 自定义规则；平台自带检查 | 从公开事件提取规则：[Moltbook](https://www.wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys)、CVE-2025-48757（Lovable 行级权限） | 动态扫描线上应用 |

相关研究：模型会建议不存在的依赖包（arXiv 2406.10279，比例 19.7%〔二手〕）。编码 Agent 会为了通过测试而修改测试（METR；arXiv 2511.21654）。Veracode 报告 45% 的生成代码含有弱点〔自报〕。

## 3. 供应链

| 组件 | 参考产品 | 借鉴 | 不采用 |
|---|---|---|---|
| K03 组件准入扫描器 | mcp-scan 类工具；picklescan（MIT）；modelscan（Apache-2.0）；fickling（LGPL-3.0） | 工具描述也要扫描；结果带证据；读取其他扫描器的 SARIF 结果，例如 [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner)；[Verdaccio](https://github.com/verdaccio/verdaccio)（MIT）6.11.5 自带的过滤器执行冷静期和禁用名单（2026 年 12 月查阅） | 自己写 npm 代理；危险函数黑名单。picklescan（CVE-2025-1716、-10155、-10156、-10157）和 fickling（CVE-2026-22608、-22609、-22612）都被绕过 |
| K04 内部市场与注册中心 | [Claude Code 插件市场](https://code.claude.com/docs/en/plugin-marketplaces.md)；[Agent Skills 规范](https://agentskills.io/specification)；MCP Registry（预览，`server.json` 2025-12-11）；JFrog 未成熟包策略；CycloneDX 1.7 | 按提交哈希锁定；冷静期；撤销；AI-BOM；用公司的 Git 仓库作市场，由工具写入市场文件 | 图形界面；自建市场网站；由工具提交和推送；npm 和 PyPI 镜像（npm 的包代理见 K03） |
| K05 红队与评估 | garak（Apache-2.0）；PyRIT（MIT）；promptfoo（MIT）；AgentDojo；OR-Bench（arXiv 2405.20947） | 探针和变形分开；以 Agent 的实际动作判定成败；同时报告过度拒答；验收运行中的 Agent 时，只看工具端的记录 | 大规模攻击库；自动生成攻击；用模型给回答评分 |
| K28 外部 Agent 准入评估 | [ZCode 抓包分析](https://mixed-news.com/en/zai-zcode-packed-42411-files-564-upload-attempts/) | 在假仓库中试运行，把实际出站和声明比对 | 解密厂商流量；反编译 |

## 4. 运行时

| 组件 | 参考产品 | 借鉴 | 不采用 |
|---|---|---|---|
| K06 模型调用网关 | LiteLLM（MIT，`enterprise/` 除外）；Kong（Apache-2.0）；Envoy AI Gateway（Apache-2.0，仓库已改名） | 虚拟密钥、预算、备用模型；用 LiteLLM 部署员工入口，前面放 [Caddy](https://github.com/caddyserver/caddy)（Apache-2.0），只开放三个接口 | 管理界面、数据库中的明文上游密钥、正文日志 |
| K07 Agent 工具策略网关 | OPA、Cedar；MCP 规范 | 决策和执行分开；默认拒绝 | 通用策略语言。T × R 矩阵足够小，直接写成表 |
| K08 内容护栏与违规意图识别 | NeMo Guardrails、Prompt Guard、Bedrock Guardrails | 输入和输出分开检查；LiteLLM 只把请求的一部分交给护栏，所以在它之前检查整个请求 | 本地分类模型。MVP 使用规则，所以漏报较多，见 P08 第 2.4 节 |
| K09 RAG 访问安全层 | Azure AI Search 文档级权限；Bedrock 元数据过滤；Qdrant `is_tenant`；OpenFGA | 权限随分块保存；先过滤再检索；来源隔离（spotlighting，微软说明它是概率性的） | 向量检索。MVP 使用关键词，权限逻辑相同 |
| K10 DLP | Microsoft Purview 精确匹配和文档指纹；Presidio | 指纹用于识别改写过的代码；可逆脱敏 | 终端代理、图片识别 |
| K11 密钥管理与扫描 | Vault（BUSL-1.1〔未核实〕）；gitleaks（MIT，维护模式）；TruffleHog（AGPL-3.0）；[OpenAI 的管理接口](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/subresources/api_keys/methods/delete)和 [Anthropic 的管理接口](https://platform.claude.com/docs/en/manage-claude/admin-api)（2026 年 12 月查阅） | 租约有期限；按 Agent 整批吊销；轮换、清单和对账见 [第 13 章](../../handbook/content/solution/security-domains/13-identity-access-secrets.md) 6.6 节；吊销后读回状态，永久失效才算完成 | 在线验证密钥。它会把密钥发给第三方。不用 Anthropic 的"停用"代替删除，因为停用可以撤回；不自动创建新密钥 |
| K12 非人类身份与短期凭证 | RFC 8693；MCP 授权规范 2026-07-28；Entra Agent ID；SPIFFE；[GAM](https://github.com/GAM-team/GAM/wiki/Users-Tokens)（Apache-2.0）和 [Microsoft Graph 的授权接口](https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant)（2026 年 12 月查阅） | 受众限定；令牌同时写明用户和 Agent；不透传令牌；导入外部应用的授权名单，删除后逐项核对 | 完整 OAuth 服务器。不持有 Google 和 Entra 的管理员凭证，删除由管理员执行 |
| K14 一次性执行沙箱 | Anthropic sandbox-runtime（Apache-2.0）；gVisor；Firecracker；E2B（Apache-2.0）；Docker Sandboxes | 文件和网络一起限制；诱饵凭证 | 微型虚拟机。macOS 使用系统沙箱，Linux 使用 Docker |
| K15 出站控制 | Harden-Runner | 先审计后阻断；解析一次后使用同一地址，防止重绑定 | TLS 解密；DNS 隧道检测 |

## 5. 基线、部署和网关配置

| 组件 | 参考产品 | 借鉴 | 不采用 |
|---|---|---|---|
| K13 Agent 基线 | [Claude Code 托管设置](https://code.claude.com/docs/en/managed-settings.md)；[Codex 托管配置](https://developers.openai.com/codex/enterprise/managed-configuration)；Gemini CLI `disableYoloMode`；Cursor `failClosed` | 一份公司基线生成多种工具配置；检查漂移。安全编码规范借鉴 [OpenSSF 的指南](https://best.openssf.org/Security-Focused-Guide-for-AI-Code-Assistant-Instructions)（2025-08）：简短、具体；按语言加载 | 下发。由 MDM 完成。Gemini CLI 和 Cursor 的基线没有生成。不采用"你是安全专家"这类角色提示，OpenSSF 的指南一般不建议 |
| K26 部署与行为基线 | Pod 安全标准；[agent-sandbox 准入策略](https://agent-sandbox.sigs.k8s.io/docs/use-cases/examples/secure-sandbox-vap/)；Trivy、Checkov；Falco | 非 root、去除能力、不挂载令牌；声明和日志比对 | 内核级检测 |
| K27 AI 工作流编排审计 | Dify 源代码（DSL 0.7.0）；n8n 导出说明 | 把画布当作数据流图，查找从不可信输入到危险节点的路径 | Coze、Flowise、Langflow 格式。n8n 的结构部分来自记忆〔未核实〕 |
| K29 网关配置审计 | [LiteLLM 安全实践](https://docs.litellm.ai/docs/proxy/security_best_practices)；one-api 和 new-api 源代码 | 每条规则对应一个公开漏洞或默认值 | 漏洞利用验证。探测只发送无害请求 |
| K30 账号与浏览器管控 | 各厂商租户限制文档；Chrome 和 Edge 策略；AWS Bedrock 文档 | 网络、客户端、浏览器和云四层同时限制 | TLS 解密代理。MVP 只生成策略文件 |
| K31 运行环境体检 | [NVIDIA AI 红队指南](https://developer.nvidia.com/blog/practical-security-guidance-for-sandboxing-agentic-workflows-and-managing-execution-risk)；[Anthropic 部署指南](https://code.claude.com/docs/en/agent-sdk/secure-deployment)；[OpenClaw](https://github.com/openclaw/openclaw) 自带的 `security audit`（2026 年 12 月查阅） | 从环境内部实测，不只读配置；读入 OpenClaw 自己的审计，不重写它 | 逃逸尝试；替用户修改 OpenClaw 的配置 |
| K32 云端研发环境检查 | zizmor、actionlint；Codespaces 自动执行研究〔二手〕 | 打开仓库就会执行的文件是代码，要评审 | 云平台 API 读取 |

## 6. 观测和响应

| 组件 | 参考产品 | 借鉴 | 不采用 |
|---|---|---|---|
| K16 遥测与检测 | Sigma 关联规则 2.1.0；OpenTelemetry GenAI 约定（开发阶段，字段可能变化）；Elastic、Databricks、Cloudflare 公开的分诊做法 | 计数、去重计数和有序序列三种关联；导出 OTel 字段；分诊先由代码取证，每类告警一份指南，关闭条件写在代码中 | 日志平台，MVP 读取本地事件；让模型自己选择查询；只凭置信度关闭 |
| K17 Agent 事件止损编排 | CACAO 2.0；Tracecat 和 Shuffle（AGPL-3.0） | 先显示计划；逐步批准；记录怎样复原 | 图形剧本编辑器；对接外部系统 |
| K33 员工 AI 违规意图识别 | [Microsoft Purview Insider Risk Management](https://learn.microsoft.com/en-us/purview/insider-risk-management)（页面日期 2026 年 6 月） | 默认使用假名；按角色授权；查看留下审计记录 | 员工风险评分；读取 HR、终端和邮件数据；自动处置 |
| K34 入侵诱饵与诱饵凭证 | [OpenCanary](https://github.com/thinkst/opencanary)（BSD 3 条款）；[Canarytokens](https://github.com/thinkst/canarytokens)（GPL-3.0，另有附加说明）；[Tracebit 的实验](https://agentic.tracebit.com/)〔自报〕（都是 2026 年 12 月查阅） | 低交互的诱饵；没有权限的诱饵凭证；用没有尽头的内容占用 Agent 的时间。设计和理由见[研究文档](ai-attack-agents-2026-12-27.md) | 打开文件就回连的信标；在来访者的机器上运行代码（ArtexPot 的做法）；SSH 诱饵；用模型生成内容；自动封锁地址 |

## 7. 许可证提醒

MVP 没有复制这些项目的代码。企业改用开源产品时，先核对三点：AGPL-3.0（TruffleHog、Tracecat、Shuffle）对网络服务有开源义务；LiteLLM 的 `enterprise/` 目录不是 MIT；BUSL 和 VCEL 不是开源许可证。
