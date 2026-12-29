# P09 业界产品对照与选型

> 适用范围：本章适用于采购产品、引入开源项目和决定自研范围。
> 责任角色：安全架构师（主责）；采购、法务、AI 平台团队（协同）
> 关联章节：[P00 产品总览](../overview/P00-overview.md)、[11 AI 供应链](../../solution/security-domains/11-ai-supply-chain.md)、[T03 供应商安全问卷](../../templates/T03-ai-vendor-security-questionnaire.md)

## 1. 概述

本章对照安全行业已公开的方案和产品，回答三个问题：哪些厂商在做；各自覆盖本方案的哪些组件；哪些组件市场上买不到。

> ⚠️ 警告：本章信息来自厂商官网、新闻稿和公开报道，截至 2026 年 12 月。AI 安全市场并购频繁，产品名称和归属变化快。采购前，必须向厂商核实产品当前的名称、功能、部署形态和数据出境情况。本章不构成产品推荐。

## 2. 市场格局

```mermaid
flowchart TB
  subgraph B1["独立初创公司（2023–2024 年集中出现）"]
    direction LR
    S1["护栏 / 提示注入检测"] --- S2["模型扫描 / 红队"] --- S3["Agent / MCP 安全"] --- S4["员工 AI 使用管控"]
  end
  subgraph B2["2025–2026 年并购整合"]
    direction LR
    M1["网络与 SASE 厂商<br/>Palo Alto · Check Point · Cato · Zscaler · F5 · Cisco"] --- M2["终端与云厂商<br/>SentinelOne · CrowdStrike"] --- M3["开发安全厂商<br/>Snyk"]
  end
  subgraph B3["当前形态"]
    direction LR
    P1["平台型套件<br/>AI 能力并入现有平台"] --- P2["云与模型厂商原生能力<br/>Microsoft · Google · AWS · NVIDIA · Meta"] --- P3["仍独立的专业厂商<br/>HiddenLayer · Zenity · Noma · Lasso 等"] --- P4["国内厂商<br/>护栏 + 评测 + 一体机"]
  end
  B1 ==> B2 ==> B3
  style B1 fill:#ece6f8,stroke:#6b4fbb
  style B2 fill:#e3ebf9,stroke:#2f66c9
  style B3 fill:#f8edcc,stroke:#b38300
```

读图要点：

- 2025 年中到 2026 年初，大部分独立的 AI 安全初创公司被网络、终端和开发安全厂商收购。收购方把它们并入原有平台，按原有产品线销售。
- 结果：企业已有的安全平台很可能已经包含部分 AI 安全能力。先盘点现有合同，再考虑新采购。
- 云和模型厂商把护栏、提示注入检测和 AI 资产态势管理作为原生功能提供，与自家模型服务绑定最紧。

具体的并购事件变化很快，记录在仓库 `docs/research/market-acquisitions.md`。本章每季度核对一次；下次核对：2027 年 3 月。

## 3. 按组件对照

下表按 [P00](../overview/P00-overview.md) 的组件编号，列出公开可得的商业产品和开源项目。"市场成熟度"表示能否直接采购满足本方案产品页"完整产品的能力"一栏的产品。

| 组件 | 海外商业产品 | 国内商业产品 | 开源项目 | 市场成熟度 |
|---|---|---|---|---|
| K01 资产与准入平台 | ServiceNow AI Control Tower、OneTrust AI Governance、Credo AI | 各 GRC 厂商的 AI 治理模块 | — | 中：治理流程可买，S 等级规则需自己配置 |
| K02 影子 AI 发现 | Netskope、Zscaler、Microsoft Defender for Cloud Apps、Palo Alto AI Access Security、Cato（Aim）、SentinelOne（Prompt Security） | 各 SASE / 上网行为管理厂商的 AI 应用识别 | Fleet（终端查询，基于 osquery；`ee/` 目录另有许可证） | 高 |
| K03 AI 组件准入扫描器 | Snyk Agent Scan、Prisma AIRS 模型扫描、HiddenLayer 模型扫描、JFrog 模型扫描 | 腾讯朱雀 AI-Infra-Guard（开源，可私有化） | Cisco mcp-scanner 和 skill-scanner、modelscan、picklescan、fickling、GuardDog、AI-Infra-Guard；Verdaccio（npm 包代理） | 中：MCP 与模型文件扫描已有产品；Skill、规则文件、IDE 插件的覆盖仍不完整 |
| K04 内部制品仓库与 MCP 注册中心 | JFrog Artifactory（含模型仓库）、Sonatype Nexus、各云厂商的私有 MCP 目录 | 各云厂商的模型与插件市场私有化版本 | Harbor、官方 MCP Registry、CycloneDX | 中：制品仓库成熟；MCP 注册中心多为早期产品 |
| K05 红队与评估 | Prisma AIRS 红队、F5 AI Red Team（CalypsoAI）、Zscaler（SPLX）、Check Point（Lakera Red）、Mindgard、HiddenLayer | 绿盟、360、奇安信、蚂蚁集团（蚁天鉴）等的大模型安全评测产品 | garak、PyRIT、promptfoo、AI-Infra-Guard | 高：攻击样本库可买；企业自己的事故样本需自建 |
| K06 模型调用网关 | Kong AI Gateway、Cloudflare AI Gateway、Azure API Management、各云厂商的模型路由 | 各云厂商的大模型服务平台 | LiteLLM、Agent Router（原名 Envoy AI Gateway） | 高 |
| K07 Agent 工具策略网关 | Zenity、Noma、Prisma AIRS Agent 防护、Cisco AI Defense 的 Agent 与 MCP 防护 | 少数厂商推出 Agent 安全网关，功能早期 | OPA、Cedar；MCP 代理类开源项目 | **低**：产品能检测和拦截通用风险，但不能执行企业自己的 T × R 矩阵、预算和爆炸半径规则 |
| K08 内容护栏与违规意图识别 | Azure AI Content Safety（Prompt Shields）、Google Model Armor、Amazon Bedrock Guardrails、Lakera Guard、Cisco AI Defense、F5 AI Guardrails、CrowdStrike（Pangea） | 阿里云 AI 安全护栏、深信服大模型安全护栏、奇安信大模型卫士、360 大模型卫士、火山引擎大模型应用防火墙 | NeMo Guardrails、LLM Guard（已归档，不建议新采用）、Llama Guard / Prompt Guard / LlamaFirewall、中国电信"见微" | 高：中文内容安全以国内产品为主 |
| K09 RAG 访问安全层 | 部分 AI-SPM 产品检查向量库配置；Microsoft Purview 对 Copilot 检索的标签控制 | — | 向量库元数据过滤 | **低**：按用户身份检索、来源标签和 T4 隔离必须自研 |
| K10 敏感数据识别与 DLP | Microsoft Purview DSPM for AI、Netskope、Zscaler、Cyera、Varonis、Nightfall | 各数据安全厂商的 AI 场景 DLP | Presidio | 高 |
| K11 密钥管理与扫描 | HashiCorp Vault、云 KMS / Secrets Manager、GitGuardian | 各云厂商 KMS | gitleaks、TruffleHog | 高 |
| K12 非人类身份与短期凭证 | Microsoft Entra Agent ID、Okta for AI Agents、CyberArk Secure AI Agents、Astrix、Aembit、Amazon Bedrock AgentCore Identity；Microsoft Defender for Cloud Apps 的应用治理（外部应用的授权） | 各 IAM / 4A 厂商的非人类身份模块 | SPIFFE / SPIRE；GAM（导出 Google Workspace 的授权） | 中：Agent 身份产品 2025–2026 年刚进入正式发布阶段 |
| K13 研发 Agent 基线管理 | 各 AI 研发工具的企业托管配置 | 同左 | — | 中：依赖各工具厂商提供的管控能力 |
| K14 一次性执行沙箱 | E2B、Daytona、各云厂商的 Agent 运行时沙箱 | 各云厂商的函数计算与容器沙箱 | gVisor、Firecracker、Dev Containers | 高 |
| K15 出站控制与终端检测 | 各 EDR 厂商（CrowdStrike、SentinelOne、Microsoft Defender） | 各 EDR 厂商 | — | 中：AI 工具专项检测规则需自己补充 |
| K16 AI 遥测与 SIEM 检测 | Microsoft Defender for Cloud AI 威胁防护、CrowdStrike Falcon、Splunk、Google SecOps | 各 SIEM / 态势感知厂商 | OpenTelemetry GenAI 语义约定 | 中：日志可以接入；AI 专用检测用例需自建 |
| K17 Agent 事件止损编排 | 各 SOAR 平台 | 各 SOAR 平台 | — | 中：平台成熟；AI 剧本需自建 |
| K18 决策记录与质检 | Arize、Fiddler 等模型监控平台 | — | Evidently | 中：漂移监控可买；决策记录与复核界面需自建 |
| K19 AI 内容标识 | Adobe Content Credentials、Google SynthID | 各大模型服务商按国内标识办法提供的标识功能 | C2PA 开源库 | 中 |
| K20 AI 代码审计工作台 | Snyk、Semgrep、GitHub Advanced Security 的 AI 辅助修复与分析 | 安恒恒脑、深信服安全 GPT 等"用 AI 做安全"产品 | Semgrep、CodeQL | 中：多模型交叉验证和人工签字流程需自建 |
| K21 反钓鱼分析与上报 | Abnormal Security、Proofpoint、Microsoft Defender for Office 365 | 各邮件安全网关厂商 | — | 高 |
| K22 高风险操作带外核验 | Pindrop、Reality Defender 等深度伪造检测 | 部分金融反欺诈厂商的深度伪造检测 | — | 中：检测可买；回拨核验和双人复核靠流程 |
| K23 AI 变更安全闸门 | 各代码平台的合并规则与代码评审产品 | 各代码托管平台的合并门禁 | danger、dependency-review-action | 中：合并规则可买；AI 发起人与测试弱化检查需自建 |
| K24 需求与设计安全评审 | IriusRisk 等威胁建模平台 | 各安全服务商的威胁建模服务 | STRIDE-GPT、Threat Composer | 中：通用威胁建模可买；T × R 规则需自己配置 |
| K25 原型与生成应用检查 | 各应用生成平台和云安全产品的检查功能 | 各云厂商的配置检查 | Semgrep、Splinter（Postgres 检查） | 中 |
| K26 部署与行为基线 | Wiz、Prisma Cloud 等云安全平台的 AI 安全态势模块 | 各云安全厂商的容器安全产品 | Trivy、Checkov、Kyverno、Falco | 中：部署检查成熟；AI 行为基线需自建 |
| K27 AI 工作流编排审计 | Zenity 等低代码与 Agent 安全平台 | 少数厂商的智能体平台安全检测 | 少量社区扫描脚本 | **低**：规则依赖所用平台的节点类型 |
| K28 外部 Agent 准入评估 | 供应商风险管理平台（只覆盖问卷） | 各测评机构的软件检测服务 | mitmproxy 等抓包工具 | **低**：问卷可买；行为验证需自己做 |
| K29 AI 网关配置审计 | 部分云安全平台的 AI 组件漏洞识别 | AI 基础设施扫描产品 | AI-Infra-Guard、Nuclei 模板 | 中：漏洞识别可买；配置规则需自建 |
| K30 账号与浏览器管控 | Netskope、Zscaler、Island、LayerX 等 | 各 SASE 与终端管理厂商 | 浏览器与客户端自带的企业策略 | 高：产品成熟，策略需逐个服务验证 |
| K31 运行环境体检 | 各容器与主机安全产品的基线检查 | 各主机安全厂商的基线检查 | deepce、amicontained 等容器检查工具；OpenClaw 自带的安全审计 | 中：主机基线可买；Agent 视角需自建 |
| K32 云端研发环境检查 | CI/CD 安全平台 | 各 DevSecOps 平台 | zizmor、actionlint、Harden-Runner | 中 |
| K33 员工 AI 违规意图识别 | Microsoft Purview Insider Risk Management | 没有找到只针对 AI 会话的同类产品 | 没有找到 | 低：通用的内部风险产品可买；公司规范和 AI 会话的关联需自建 |
| K34 入侵诱饵与诱饵凭证 | Thinkst Canary、Tracebit、Zscaler Deception | 长亭谛听、HFish（免费） | OpenCanary、Canarytokens | 高：通用的诱饵产品成熟；放在哪里、登记哪些扫描器需自己决定。没有找到独立的测量说明它们对攻击 Agent 的效果 |

## 4. 国内厂商概览

| 厂商 | 主要产品或方案 | 对应组件 | 说明 |
|---|---|---|---|
| 奇安信 | 大模型卫士 | K08、K10 | 面向大模型和 Agent 的数据泄露与提示词攻击防护；支持软件和软硬件一体部署 |
| 360 | 大模型卫士防护系统 | K08、K05 | 内容护栏与内容评测两类能力 |
| 深信服 | 大模型安全护栏；安全 GPT | K08；K20 | 前者防护 AI 自身，后者是"用 AI 做安全" |
| 阿里云 | AI 安全护栏（AI 云盾系列）；Agent Identity〔二手〕；Higress、Nacos、OpenSandbox（开源） | K08、K10；K12；K06、K04、K14 | 护栏覆盖模型服务、AI 应用和 Agent；API 调用模式。Higress 的护栏插件默认不打开 |
| 火山引擎 | 大模型应用防火墙；AgentSentry〔二手〕；DeerFlow、vArmor（开源） | K08；K07、K12；K15 | 防火墙面向 OWASP LLM Top 10 风险。AgentSentry 于 2026 年 9 月发布，合并身份、Agent 和 AI 助手安全 |
| 腾讯 | 朱雀实验室 AI-Infra-Guard、CubeSandbox（开源）；AI Agent 安全网关、LLM-WAF〔二手〕 | K03、K05、K26；K14、K15；K06、K07、K08 | AI-Infra-Guard 做 AI 基础设施漏洞扫描、MCP Server 与 Skill 扫描、越狱评估 |
| 绿盟科技 | 大模型安全评估类产品 | K05 | 公开资料较少，需向厂商核实当前产品 |
| 安恒信息 | 恒脑安全智能体 | K20 | 定位为"用 AI 做安全"，不直接防护 AI 自身 |
| 蚂蚁集团 | 蚁天鉴 | K05、K08 | 大模型安全检测与防御 |
| 中国电信 | "见微"大模型安全护栏 | K08 | 2025 年开源 |

国内产品的特点：

- 护栏和内容评测成熟，中文内容安全和国内合规要求（备案评估、内容标识）覆盖好。
- 多提供私有化部署或一体机，适合 L3 数据不能出境或不能上公有云的企业。
- Agent 策略网关、MCP 注册中心和 Agent 身份类产品在 2026 年陆续发布，公开资料仍然较少。四家大型公司的对比和本方案的差距见仓库 `docs/research/big-company-ai-security.md`。

## 5. 对照结论

1. **可以直接采购的组件**：K02、K06、K08、K10、K11、K14、K21。这些组件的市场成熟，优先评估现有平台合同中是否已包含。
2. **采购或使用开源，再大量配置的组件**：K01、K03、K04、K05、K12、K13、K15、K16、K17、K19、K20、K26、K30、K34。产品提供引擎，企业补充自己的分级规则、检测用例和剧本。K34 的 MVP 只用来验证隔离和告警流程，没有遇到过真实的攻击者。
3. **市场上买不到完整产品的组件**：K07、K09、K18 的核心部分，以及 K22 的流程部分。原因：它们依赖企业自己的信任等级、风险等级、权限模型和业务规则。
4. **以自研检查为主的组件**：K23、K24、K25、K27、K28、K29、K31、K32、K33。除 K33 外，它们多是接入流水线的脚本，成本低。开源工具可以覆盖一部分，规则要自己写。
5. **护栏产品不能替代策略网关**。护栏判断"这段内容是否危险"；策略网关判断"这个会话在当前污点状态下能否执行这个 R 等级的操作"。两者都需要。
6. **防止被单一平台锁定**。并购使 AI 安全能力集中到少数平台。K07 的策略定义和 K16 的遥测字段要保持厂商中立（例如使用 OPA / Cedar 和 OpenTelemetry），以便更换底层产品。

## 6. 选型检查项

对任何候选产品，按下列问题核实，并把答案记入 [T03 供应商安全问卷](../../templates/T03-ai-vendor-security-questionnaire.md)：

| 检查项 | 要求 |
|---|---|
| 覆盖范围 | 产品对应哪些组件编号；产品页"完整产品的能力"一栏中哪些项不支持 |
| 部署形态 | SaaS、私有化或一体机；提示和输出内容是否离开企业网络 |
| 中文能力 | 中文提示注入和中文敏感内容的检出率；用企业自己的样本测试 |
| 延迟与可用性 | 在线护栏的增加延迟；产品故障时是放行还是阻断（必须可配置） |
| 证据输出 | 裁决是否带原因和证据；日志能否按 OpenTelemetry GenAI 字段导出到 K16 |
| 规则可定制 | 能否接入企业的 T / R / L 等级；能否调用外部策略引擎 |
| 厂商稳定性 | 是否处于并购过渡期；产品路线和支持期限 |
