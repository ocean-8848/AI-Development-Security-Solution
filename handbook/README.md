# AI研发安全方案与产品（ADSS，AI Development Security Solution）

> 版本：v1.0（2026-12）
> 状态：方案可以使用；产品是演示级别，不用于生产。
> 适用对象：引入、开发或运营 AI 系统的企业。读者包括决策层、安全负责人、架构师、实施工程师、法务与合规人员。
> 形式：安全方案（文字 + 架构图 + 控制要求）+ 安全产品（34 个组件的介绍和可运行版本）+ 交互工具 + 实施模板。
> 编写规范：80% 遵循 ASD-STE100 受控语言（短句、主动语态、一词一义）。见 [编写规范](docs/WRITING-GUIDE.md)。

## 1. 执行摘要

**先选任务，不必按章读。** 保护 AI 和用 AI 做安全是两条独立主线。产品是可选的参考实现。

| 现在要做什么 | 从哪里开始 | 交付什么 |
|---|---|---|
| 决定是否投入 | [实施路线图（18）](content/solution/delivery/18-implementation-roadmap.md) 第 1 节 | 试点范围、预算和停止条件 |
| 开放员工使用、治理存量 | [员工使用 AI 助手（04）](content/solution/scenarios/04-employee-ai-assistants.md) → [全景与威胁模型（01）](content/solution/governance/01-landscape-threat-model.md) 第 2.4 节 | 批准清单和整改工单 |
| 向个人或企业交付 Agent | [产品生命周期（20）](content/solution/lifecycle/20-product-lifecycle.md) 第 6.5 节 → [云端部署与外部 AI（21）](content/solution/lifecycle/21-cloud-deployment-external-ai.md) 第 6.7 节 → [系统准入评审表（T01）](content/templates/T01-ai-system-intake-review.md) 第 14.1 节 | ToC / ToB 生命周期验收与交付签收 |
| 上线研发助手、知识库或业务 Agent | [场景落地（19）](content/solution/delivery/19-scenario-tooling.md) 第 1 节 → [定级](interactive/scenario-scoping.html) → [系统准入评审表（T01）](content/templates/T01-ai-system-intake-review.md) | 评审决定和证据附件 |
| 验收与复评 | [审计清单与成熟度（17）](content/solution/delivery/17-audit-checklist-maturity.md) 第 3 节 | 抽查记录与复测结论 |
| 用 AI 改进安全工作 | [用 AI 做安全（22）](content/solution/ai-for-security/22-ai-for-security.md) → 各领域实践（23–29），安全审计另查 [AI 辅助安全审计（14）](content/solution/security-domains/14-ai-assisted-security-audit.md) | 对照试验与继续或退出决定 |
| 采购或自研 | [产品总览（P00）](content/capabilities/overview/P00-overview.md) → [市场选型（P09）](content/capabilities/market/P09-market.md) → [供应商安全问卷（T03）](content/templates/T03-ai-vendor-security-questionnaire.md) | 现有能力缺口与采购依据 |

AI 正在进入企业的每一个环节：员工用它写作和分析，研发用它写代码，业务用它服务客户，Agent 用它自动执行任务。AI 带来了一类新风险：**模型的行为由输入决定，而输入可能来自攻击者**。传统的边界防护和代码审计无法覆盖这类风险。

![一次提问从员工到业务系统，每一站可能出什么事，用什么挡住](generated/figures/journey.svg)

看图的方法：中间一排是一次提问经过的五站。往上看，是这一站可能出的事。往下看，是挡住它的办法，以及写在哪一章。最下面一行管住全程。图没有画出全部风险，完整清单见[第 01 章](content/solution/governance/01-landscape-threat-model.md)第 3 节。

本方案给出一套可执行、可审计的企业 AI 安全体系。它分为两部分：**安全方案**说明必须做到什么，**安全产品**说明用什么做到。

| 方案要素 | 内容 |
|---|---|
| 一个控制模型 | **4+1 控制模型**：治理贯穿；准入 → 约束 → 观测 → 响应形成闭环 |
| 一套分级体系 | 输入来源信任等级 T0–T4、操作风险等级 R0–R3、数据分级 L1–L4、场景风险等级 S1–S3、成熟度 ML1–ML4 |
| 一条核心规则 | 由模型之外的组件，按"输入来源信任等级 × 操作风险等级"决定放行、记录、人工确认或拒绝 |
| 十二层治理 | 一次 AI 请求经过的七层，和贯穿每一层的五件事。每层都写明风险、方案和覆盖程度 |
| 五个使用场景 | 员工 AI 助手、AI 辅助研发、AI 应用与 RAG、Agent 与自动化、AI 参与业务决策 |
| 八个安全域 | 模型、数据与隐私、供应链、输出、身份与权限、AI 辅助审计、监控与响应、人员 |
| 落地工具 | 编号的控制要求和证据、44 条基线控制、审计清单、成熟度模型、90 天路线图、4 份模板、7 个交互工具 |
| 六类安全产品 | 34 个组件，每个都有自己实现的最小版本（MVP），并附业界产品对照。见 [产品总览](content/capabilities/overview/P00-overview.md) |

> ⚠️ 警告：只靠系统提示或模型自身的"安全对齐"防御 AI 风险是无效的。本方案的全部关键控制都位于模型之外。

## 2. 方案结构

### 2.1 治理哪些层

**设计顺序**：治理定责任（02–03）→ 场景定范围（04–08）→ 共用能力定控制（09–16）→ 研发和部署定实施点（20–21）→ 组合与建设（19、18）→ 验收（17）。章节编号保留供查阅。

十二层用于查漏，4+1 用于检查每个场景从准入到响应是否完整。第 19 章按责任团队分工，不改变 T01 的场景编号。先确认企业已有能力，再查产品能补哪项缺口。

![一次 AI 请求经过七层，五件事贯穿每一层](generated/figures/layers.svg)

十二层共 80 类风险、324 条控制。12 份公开风险清单的 290 条中，267 条已归入，23 条写明了不管的原因。

每一层的风险、方案和覆盖程度见[第 01 章](content/solution/governance/01-landscape-threat-model.md)第 2 节。用[分层治理地图](interactive/governance-map.html)可以逐层点开。已经有存量的风险拆成三条线：卡新增和更新、清存量、定期巡查，见同一章 2.4 节。

### 2.2 章节怎样组织

```mermaid
flowchart TB
    subgraph P1["第一篇 · 全景与治理：定分级、定规则"]
        direction TB
        C01["01 全景与威胁模型<br/>分级体系 · 4+1 控制模型"]
        C02["02 AI 安全治理<br/>资产清单 · 准入 · 例外"]
        C03["03 标准与合规<br/>法规义务 · 标准映射"]
    end
    subgraph P2["第二篇 · 使用场景：企业怎样用 AI"]
        direction TB
        C04["04 员工 AI 助手"]
        C05["05 AI 辅助研发"]
        C06["06 AI 应用与 RAG"]
        C07["07 Agent 与自动化"]
        C08["08 AI 业务决策"]
    end
    subgraph P3["第三篇 · 横切安全域：要保护什么"]
        direction TB
        C09["09 模型"]
        C10["10 数据与隐私"]
        C11["11 供应链"]
        C12["12 输出"]
        C13["13 身份与权限"]
        C14["14 AI 辅助审计"]
        C15["15 监控与响应"]
        C16["16 人员"]
    end
    subgraph P4["第四篇 · 落地与评估：验证与推进"]
        direction TB
        C17["17 审计清单与成熟度"]
        C18["18 实施路线图"]
        C19["19 场景拆解与产品映射"]
    end
    subgraph P5["第五篇 · 产研全流程与外部边界：场景组合"]
        direction TB
        C20["20 产研全流程<br/>需求到下线"]
        C21["21 云端、部署与外部 AI<br/>11 个关注点"]
    end
    subgraph P6["第六篇 · AI 赋能安全：反过来用 AI"]
        direction TB
        C22["22 AI 赋能安全<br/>总览"]
        C23["23 安全测试"]
        C24["24 安全运营"]
        C25["25 代码安全"]
        C26["26 数据安全"]
        C27["27 合规"]
        C28["28 终端、云、<br/>身份与网络"]
        C29["29 情报、响应、<br/>反欺诈与供应商"]
    end
    subgraph PR["第二部分 · 安全产品：用什么做到"]
        direction TB
        D0["P00 产品总览<br/>34 个组件"]
        D1["P01 – P06<br/>六类产品介绍"]
        D2["P07 · P08<br/>详细设计 · 测试与局限"]
        D3["P09 · P10<br/>业界对照 · 风险与难点"]
    end
    subgraph TP["附录 · 模板：直接填写使用"]
        direction TB
        T01["T01 准入评审单"]
        T02["T02 事件响应手册"]
        T03["T03 供应商问卷"]
        T04["T04 金融专项验收<br/>及对账单"]
    end
    P1 ==>|"分级体系和控制模型适用于每个场景"| P2
    P2 ==>|"场景章节引用安全域的控制编号"| P3
    P3 ==>|"全部控制汇总为审计清单和路线图"| P4
    P4 ==>|"同一套控制编号"| P5
    P5 ==>|"同样的约束用于安全工作自身"| P6
    P2 --> I01["行业专项 I01 · 金融与交易 Agent 安全"]
    I01 -->|"验收时填写 T04"| TP
    P6 ==>|"每章列出落实控制的产品"| PR
    PR -.->|"评审、响应、采购时使用"| TP
    classDef gov fill:#fffefb,stroke:#b38300
    classDef use fill:#fffefb,stroke:#2f66c9
    classDef dom fill:#fffefb,stroke:#6b4fbb
    classDef imp fill:#fffefb,stroke:#b65f00
    class C01,C02,C03 gov
    class C04,C05,C06,C07,C08 use
    class C09,C10,C11,C12,C13,C14,C15,C16 dom
    class C17,C18,C19,C20,C21,D0,D1,D2,D3,T01,T02,T03,T04 imp
    style P1 fill:#f8edcc,stroke:#b38300
    style P2 fill:#e3ebf9,stroke:#2f66c9
    style P3 fill:#ece6f8,stroke:#6b4fbb
    style P4 fill:#fbead0,stroke:#b65f00
    style P5 fill:#e3ebf9,stroke:#2f66c9
    style P6 fill:#ece6f8,stroke:#6b4fbb
    style PR fill:#dcf2e7,stroke:#0e8f63
    style TP fill:#fffefb,stroke:#b65f00,stroke-dasharray:4 3
```

读图要点：

- 第一篇定义全书的分级体系和控制模型。第一次定级先看第 01 章第 4、5 节。
- 第二篇按"企业怎样用 AI"组织，第三篇按"要保护什么"组织。每条控制要求只在主责章节写一次，第 17 章的清单由程序从各章生成。
- 第四篇把全部控制要求汇总成审计清单、成熟度模型和路线图。
- 第五篇把前面的控制放进两条真实的线：产品从需求到下线，以及数据和代码越过企业边界的每个地方。
- 第六篇换一个方向：用 AI 做安全工作。22 章是总览，23 至 29 章每章讲一组安全领域，并拆解典型产品。它不定义新的控制要求。
- 第二部分按类别介绍产品。每个方案章节的第 4 节末尾，用"落实控制的产品"一表链接到产品页。产品页列出它完全做到和部分做到的控制，并写明差什么。
- 局限：章节按主题划分。一个真实系统通常同时涉及多个场景和多个安全域。

## 3. 章节目录

第一部分 · 安全方案包括第一篇到第六篇和行业专项。第二部分 · 安全产品包括 P00 到 P10。仓库中每个目录放什么，见仓库根目录 `README.md` 的"目录"。

### 第一篇 · 全景与治理

| # | 章节 | 核心内容 | 控制前缀 |
|---|---|---|---|
| 01 | [全景与威胁模型](content/solution/governance/01-landscape-threat-model.md) | 使用场景、资产、攻击面、威胁目录、4+1 控制模型、场景定级 | — |
| 02 | [AI 安全治理](content/solution/governance/02-ai-governance.md) | AI 资产清单、责任矩阵、准入流程、风险登记与例外 | GOV |
| 03 | [标准与合规](content/solution/governance/03-standards-compliance.md) | NIST AI RMF、ISO/IEC 42001、EU AI Act、OWASP、国内法规 | CMP |

### 第二篇 · 使用场景

| # | 章节 | 核心内容 | 控制前缀 |
|---|---|---|---|
| 04 | [员工使用 AI](content/solution/scenarios/04-employee-ai-assistants.md) | 影子 AI、企业租户、提示与上传的数据防泄漏 | USE |
| 05 | [AI 辅助研发](content/solution/scenarios/05-ai-assisted-development.md) | IDE / Coding Agent / CLI 的权限、沙箱、密钥隔离 | DEV |
| 06 | [AI 应用与 RAG](content/solution/scenarios/06-ai-applications-rag.md) | 提示注入、按权限检索、上下文隔离、上线前红队 | APP |
| 07 | [Agent 与自动化](content/solution/scenarios/07-agent-automation.md) | 信任 × 风险决策矩阵、策略网关、人工确认、MCP | AGT |
| 08 | [AI 业务决策](content/solution/scenarios/08-ai-business-decisions.md) | 自治等级、人工复核、责任归属、回滚 | BIZ |

### 第三篇 · 横切安全域

| # | 章节 | 核心内容 | 控制前缀 |
|---|---|---|---|
| 09 | [模型安全](content/solution/security-domains/09-model-security.md) | 供应商尽调、越狱、模型投毒与窃取、自托管推理服务 | MDL |
| 10 | [数据安全与隐私](content/solution/security-domains/10-data-security-privacy.md) | 数据分级与模型部署方式、知识库权限、投毒、留存 | DAT |
| 11 | [AI 供应链](content/solution/security-domains/11-ai-supply-chain.md) | 模型、数据集、插件与依赖的准入、锁定与重新扫描 | SCM |
| 12 | [AI 输出安全](content/solution/security-domains/12-ai-output-security.md) | 输出即不可信输入、外链外泄、生成代码门禁 | OUT |
| 13 | [身份、权限与密钥](content/solution/security-domains/13-identity-access-secrets.md) | 非人类身份、代表用户访问、短期凭证、职责分离、AI 应用的密钥管理 | IAM |
| 14 | [AI 辅助安全审计](content/solution/security-domains/14-ai-assisted-security-audit.md) | 多模型交叉验证工作流、能力边界、人工签核 | AUD |
| 15 | [监控与响应](content/solution/security-domains/15-monitoring-detection-response.md) | AI 遥测字段、检测用例、事件响应、红队 | DET |
| 16 | [人员与意识](content/solution/security-domains/16-people-awareness.md) | AI 钓鱼、深度伪造、分角色培训、带外核验 | PPL |

### 第四篇 · 落地与评估

| # | 章节 | 核心内容 |
|---|---|---|
| 17 | [审计与成熟度](content/solution/delivery/17-audit-checklist-maturity.md) | 全部控制要求汇总、ML1–ML4 判定规则、审计方法 |
| 18 | [实施路线图](content/solution/delivery/18-implementation-roadmap.md) | 基线控制、50 人以下团队的首周、90 天三阶段计划、组织与度量 |
| 19 | [场景拆解与产品映射](content/solution/delivery/19-scenario-tooling.md) | 每类风险归谁负责、每个场景的控制链路和最小配置、场景 × 组件矩阵、建设顺序 |

### 第五篇 · 产研全流程与外部边界

| # | 章节 | 核心内容 | 控制前缀 |
|---|---|---|---|
| 20 | [产研全流程安全](content/solution/lifecycle/20-product-lifecycle.md) | 需求、设计、原型、编码、评审、测试、构建、发布、运维、下线；各角色的做法 | PDL |
| 21 | [云端研发、部署与外部 AI](content/solution/lifecycle/21-cloud-deployment-external-ai.md) | 云端 Agent、云 IDE、AI 部署、Agent 运行环境、代码泄密、外部 Agent、Skill 市场、工作流编排、AI 网关、影子 AI | CLD |

### 第六篇 · AI 赋能安全

| # | 章节 | 核心内容 |
|---|---|---|
| 22 | [AI 赋能安全](content/solution/ai-for-security/22-ai-for-security.md) | 领域地图、共同的结构、领域之间怎样连接、自主权的五个级别、费用和模型资格、怎样看产品、拆解过的产品目录 |
| 23 | [AI 赋能安全测试](content/solution/ai-for-security/23-ai-for-security-testing.md) | 代码审计和渗透测试连成一条线；拆解 ARTEX、XBOW、Aikido、Strix 等产品 |
| 24 | [AI 赋能安全运营](content/solution/ai-for-security/24-ai-for-soc.md) | 告警分诊、检测规则、威胁狩猎、钓鱼邮件；自动关闭的条件 |
| 25 | [AI 赋能代码安全](content/solution/ai-for-security/25-ai-for-code-security.md) | 安全开发生命周期各阶段、Skill 和流水线的选择、修复的四项证据、漏洞排序 |
| 26 | [AI 赋能数据安全](content/solution/ai-for-security/26-ai-for-data-security.md) | 数据分类分级、敏感数据检测、标签怎样起作用 |
| 27 | [AI 赋能合规](content/solution/ai-for-security/27-ai-for-compliance.md) | 条款库、证据收集、四种状态、规则对 AI 的要求 |
| 28 | [AI 赋能终端、云、身份与网络](content/solution/ai-for-security/28-ai-for-infrastructure.md) | 终端 Agent 的检测、云权限收紧、身份与网络 |
| 29 | [AI 赋能情报、响应、反欺诈与供应商](content/solution/ai-for-security/29-ai-for-threats-people.md) | 威胁情报、外部暴露面、事件响应、深度伪造、意识演练、供应商风险 |

### 行业专项解决方案

| 编号 | 方案 | 交付内容 |
|---|---|---|
| I01 | [金融与交易 Agent 安全](content/industries/I01-financial-agents.md) | 交易所、钱包、付费 API 与企业采购的八域评审、放行判定和异常处置 |

### 第二部分 · 安全产品

| # | 章节 | 核心内容 |
|---|---|---|
| P00 | [产品总览](content/capabilities/overview/P00-overview.md) | 产品全景、34 个组件的目录、按场景选工具、快速开始、统一的设计规则 |
| P01 | [治理、人员与业务产品](content/capabilities/governance/P01-governance-people.md) | 资产与准入、影子 AI 发现、决策质检、内容标识、反钓鱼、带外核验 |
| P02 | [产研流程产品](content/capabilities/development/P02-development.md) | 设计评审、原型检查、变更闸门、AI 审计工作台 |
| P03 | [供应链产品](content/capabilities/supply-chain/P03-supply-chain.md) | 准入扫描器、内部组件市场、外部 Agent 准入、红队与评估 |
| P04 | [运行时产品](content/capabilities/runtime/P04-runtime.md) | 模型网关、策略网关、护栏、RAG 安全层、敏感数据识别、密钥、身份、沙箱、出站代理 |
| P05 | [基线、部署与配置检查产品](content/capabilities/posture/P05-posture.md) | Agent 基线、账号与浏览器、运行环境体检、云端研发环境、部署边界、工作流、AI 网关 |
| P06 | [观测与响应产品](content/capabilities/detection-response/P06-detect-respond.md) | 检测与告警、止损编排、控制台 |
| P07 | [核心产品详细设计](content/capabilities/design/P07-core-design.md) | 扫描器、策略网关和护栏的规则、裁决顺序和策略示例 |
| P08 | [测试结果与生产化](content/capabilities/verification/P08-verification.md) | 自动化和真实模型测试、公共局限、从 MVP 到生产 |
| P09 | [业界产品对照与选型](content/capabilities/market/P09-market.md) | 市场格局、按组件对照商业和开源产品、国内厂商、选型检查项 |
| P10 | [产品自身的风险与落地难点](content/capabilities/risks/P10-risks-challenges.md) | 员工使用 AI 的全部方面、审计幻觉和完整性、渗透测试 Agent、网关和身份的风险、行业痛点、引入产品前的 12 个问题 |

### 附录 · 模板

| # | 模板 | 用途 |
|---|---|---|
| T01 | [准入评审单](content/templates/T01-ai-system-intake-review.md) | 新 AI 场景上线前的定级与评审 |
| T02 | [事件响应手册](content/templates/T02-ai-incident-runbook.md) | AI 相关事件的分级、处置与复盘 |
| T03 | [供应商安全问卷](content/templates/T03-ai-vendor-security-questionnaire.md) | 评估 AI SaaS、模型 API 与插件供应商 |
| T04 | [金融与交易 Agent 专项验收及对账单](content/templates/T04-financial-review.md) | 按动作记录、测试、对账、复核和签收 |

## 4. 交互工具

涉及状态、参数和决策组合的内容，用交互工具验证。工具中的数据均为示例。

| 工具 | 用途 | 对应章节 |
|---|---|---|
| [分层治理地图](interactive/governance-map.html) | 点开每一层，查看风险、方案、控制和产品；按 12 份外部清单检查有没有遗漏 |
| [防御架构探索器](interactive/defense-architecture.html) | 点击架构中的每个组件，查看职责、实现、局限和风险；关闭组件，查看哪些威胁失去覆盖 | 01 |
| [金融 Agent 安全评估中心](interactive/financial-review.html) | 回答业务画像问题，得到风险画像、逐动作建议、禁止项、适用控制、验收清单和整改优先级，导出按 T04 排列的报告 | I01、T04 |
| [使用场景定级与控制选取](interactive/scenario-scoping.html) | 回答场景、数据、用途和合规问题，得到 S 等级、评审要求、候选控制，以及申请人任务单 | 01、02 |
| [信任 × 风险决策矩阵](interactive/trust-risk-matrix.html) | 选择输入来源和操作，得到放行、记录、人工确认或拒绝 | 07、13 |
| [攻击路径模拟器](interactive/attack-path-simulator.html) | 逐步播放 5 条攻击链，开关控制，查看在哪一步被拦截 | 05、06、07、11、21 |
| [成熟度自评](interactive/maturity-assessment.html) | 逐项自评，得到各域得分、雷达图、成熟度等级和优先缺口 | 17 |

## 5. 按角色阅读

| 角色 | 阅读顺序 | 产出 |
|---|---|---|
| 50 人以下的团队 | 本页 → 01 第 4、5 节 → 18 第 2 节 | 首周五件事，然后是基线控制 |
| 决策层（CEO、CIO、CISO） | 本页 → 01 → 02 → P10 第 1、4 节 → 17 第 3 节 → 18 | 批准 AI 安全政策、组织和预算 |
| 安全负责人 | 01 → 02 → 03 → 07 → 14 → 15 → 22 → 23 → P10 → 17 → 18 | 建立 AI 资产清单、准入流程和审计计划 |
| 架构师 / 平台团队 | 01 → 06 → 07 → 13 → 12 → 10 → 15 → P00 → P04 → P07 | 策略网关、身份与日志的参考架构 |
| 研发负责人 | 01 → 05 → 20 → 11 → 12 → 14 → 22 第 3 节 → 23 第 2 节 → P02 → P03 → P05 | 研发 Agent 基线配置和插件准入流程 |
| 安全运营、终端管理团队 | 01 → 15 → 22 → 24 → P10 的 3.11 → P06 → 仓库 `docs/agent-security.md`（盘点的验收） | 告警分诊试点、Agent 盘点、告警治理 |
| 业务责任人 | 01 → 04 → 08 → T01 | 场景定级与准入评审 |
| 采购与选型 | P00 → P09 → P10 → T03 | 采购或自研的决定、供应商评估记录 |
| 法务、合规与数据保护 | 01 → 03 → T01 第 4.1 和 17.1 部分 → 10 → 08 → 26 → 27 → T03 | 准入时的义务判定、合规义务映射、供应商合同条款、分类分级试点 |

## 6. 编号速查

| 编号 | 含义 | 定义在 |
|---|---|---|
| T0–T4 | 输入来源的信任等级。T4 最不可信 | 第 01 章第 4 节 |
| R0–R3 | 操作的风险等级。R3 不可逆或影响大 | 第 01 章第 4 节 |
| L1–L4 | 数据分级。L4 最敏感 | 第 01 章第 4 节 |
| S1–S3 | 使用场景的风险等级。S3 最高 | 第 01 章第 5 节 |
| SEV1–SEV4 | 事件的严重等级。SEV1 最严重 | 第 15 章 5.4 节 |
| A1–A3 | AI 在业务决定中的自主等级。A3 由 AI 直接决定 | 第 08 章第 1 节 |
| ML1–ML4 | 企业的成熟度等级 | 第 17 章第 4 节 |
| `GOV-01` 一类 | 控制要求。前三个字母表示章节 | 第 3 节的目录 |
| K01–K34 | 产品组件 | [P00](content/capabilities/overview/P00-overview.md) 第 3 节 |
| UC-01–UC-50 | 检测用例 | 第 15 章 5.3 节 |
| P00–P10 | 产品页 | 第 3 节的目录 |
| I01 | 行业专项方案 | 第 3 节的目录 |
| T01–T04 | 模板。两位数字，与信任等级 T0–T4 无关 | 第 3 节的目录 |

## 7. 信息分层

本方案始终区分三类信息：

- **公开事实**：标准与法规原文、厂商公告、CVE、法院判决、研究机构报告。时效性内容写明"截至 2026 年 12 月公开资料"。
- **业界通用做法**：没有单一权威来源、但被广泛采用的做法。
- **本方案设计**：4+1 控制模型、T0–T4、R0–R3、L1–L4、S1–S3、ML1–ML4、控制编号与决策矩阵。

> 💡 注意：法规和标准会更新。实施前，由法务与合规团队核对第 03 章所列条款的最新状态。
