# 22 AI 赋能安全

> 适用范围：本章适用于准备用 AI 提升安全工作的团队。先读本章，再读自己的领域。
> 责任角色：安全负责人（主责）；各安全领域负责人、AI 平台、采购（协同）
> 关联章节：[14 AI 辅助安全审计](../security-domains/14-ai-assisted-security-audit.md)、[15 监控与响应](../security-domains/15-monitoring-detection-response.md)、[07 Agent 与自动化](../scenarios/07-agent-automation.md)

## 1. 概述

### 试点怎样判断是否值得继续

先从只读建议开始。选同一批已脱敏、已裁定的历史任务，按难度分组。不同人员分别按原流程和 AI 辅助流程处理。隐藏参考答案，由独立人员复核。记录模型、提示版本和每组样本量。第 14 章规定安全审计约束，本篇比较工作效果。

| 工作 | 人工对照与辅助流程 | 不能只看速度 |
|---|---|---|
| 告警分诊 | 人工读日志，对照先看摘要再核原始记录 | 比较重大漏判数和复核总时长 |
| 代码审查 | 人工独立审查，对照先看候选问题再验证 | 比较确认问题数和误报处理工时 |
| 合规取证 | 人工找条款，对照核对 AI 推荐的证据 | 比较错误引用数和缺失证据数 |

每项合格任务成本 = 同期人工、模型、平台和返工费用之和 ÷ 合格任务数。没有合格任务时直接判失败。试点前约定可接受的质量下限与费用上限。出现重大漏判或未经授权的动作时，暂停辅助流程，恢复人工处理。仅在质量达标后比较节省的时间和费用。

前面的章节主要回答"怎样保护 AI"。第 22 至 29 章回答"怎样用 AI 做安全工作，别人做到了什么程度"。这八章不定义新的控制要求，只引用已有的编号。

美国 NIST 在 2025 年 12 月发布的《网络安全 AI 概况》初稿把问题分成三类：保护 AI、用 AI 防御、抵挡用 AI 的攻击。[来源 1](https://csrc.nist.gov/pubs/ir/8596/iprd) 这八章属于第二类。没有找到它的正式版。

看完全部领域，有四个共同的结论：

1. **范围越窄，效果越好。** 给出证据，问一个小问题，模型做得好。让它"找出攻击"，做得很差。
2. **说"有问题"比说"没问题"可信。** 在公布了数字的项目中，精确率高的较多，召回率低或者没有公布。这些数字大多是自报，被测对象也不同，不能当作总体水平。
3. **成功的公司没有把问题整个交给模型。** 它们各自得到了相近的结构，见第 3 节。
4. **厂商的数字不能直接比较。** "准确率"常常是与自己人一致的比例，见第 6 节。

## 2. 领域地图

| 领域 | 章 | 证据最好的用途 | 还不能交给 AI 的 | 建议从哪里开始 |
|---|---|---|---|---|
| 安全测试 | [23](23-ai-for-security-testing.md) | 自动渗透测试，有独立验证 | 没有隔离的生产系统 | 在副本上测一个应用 |
| 安全运营 | [24](24-ai-for-soc.md) | 钓鱼邮件分诊、告警调查摘要 | 没有条件的自动关闭；主动狩猎 | 一类低危告警的分诊建议 |
| 代码安全 | [25](25-ai-for-code-security.md) | 代码评审、静态告警过滤 | 只靠 AI 的发布门禁 | 合并前评审，只评论不阻断 |
| 数据安全 | [26](26-ai-for-data-security.md) | 给字段提出标签 | 认定重要数据；识别复述的机密 | 一个业务域的字段 |
| 合规 | [27](27-ai-for-compliance.md) | 检查证据的日期和来源 | 判断控制有效；签字 | 用上一次审计回放 |
| 终端 | [28](28-ai-for-infrastructure.md) | 告警过滤、样本解释 | 单独决定隔离服务器 | 盘点终端上的 Agent |
| 云 | [28](28-ai-for-infrastructure.md) | 告警调查 | 枚举全部资源 | 与分析员并行运行 |
| 身份 | [28](28-ai-for-infrastructure.md) | 找策略缺口 | 直接启用全局策略 | 给权限复核排序 |
| 网络 | [28](28-ai-for-infrastructure.md) | 在流量之外测试防火墙 | 大模型放进流量路径 | 测试现有规则 |
| 威胁情报和攻击面 | [29](29-ai-for-threats-people.md) | 摘要和归类 | 归因 | 与本企业有关的周报 |
| 事件响应 | [29](29-ai-for-threats-people.md) | 回答很窄的问题 | 独自还原全过程 | 用旧事件测试 |
| 反欺诈和深度伪造 | [29](29-ai-for-threats-people.md) | 作为一个信号 | 单独决定付款 | 先做回拨核实 |
| 安全意识 | [29](29-ai-for-threats-people.md) | 编写演练内容 | 给员工打分 | 提高上报率 |
| 供应商和依赖包 | [29](29-ai-for-threats-people.md) | 发现恶意代码 | 把供应商的说法当证据 | 只问缺少的材料 |

**先选哪个领域？** 同时满足三个条件的先做：每天有重复的工作；有历史结论可以用来测试；做错了能撤销。三个条件都不满足的领域，先不用 AI。

## 3. 共同的结构

### 3.1 五层：过滤、取证、判断、核对、决定

```mermaid
flowchart TB
    subgraph A["① 确定性过滤：规则和代码先处理已知情况"]
        direction TB
        a1["已知无害<br/>直接处理"]
        a2["重复和同类<br/>合并"]
        a3["其余<br/>进入下一步"]
    end
    subgraph B["② 取证：代码收集固定的证据"]
        direction TB
        b1["资产和身份<br/>上下文"]
        b2["历史结论<br/>和处理指南"]
        b3["查询失败<br/>记为没有检查"]
    end
    subgraph C["③ 判断：范围很窄的模型"]
        direction TB
        c1["一类告警或一个阶段<br/>一个专用 Agent"]
        c2["输出固定格式<br/>带引文"]
    end
    subgraph D["④ 核对：不相信判断者自己"]
        direction TB
        d1["代码核对引文"]
        d2["另一个上下文<br/>负责反驳"]
        d3["PoC 或测试"]
    end
    subgraph E["⑤ 决定：代码或人"]
        direction TB
        e1["条件写在代码中<br/>自动处理一小类"]
        e2["✋ 人决定其余"]
        e3["抽查已处理的结果"]
    end
    A ==>|"减少数量和费用"| B
    B ==>|"同一份证据可以重放"| C
    C ==>|"候选结论"| D
    D ==>|"有证据的结论"| E
    style A fill:#e3ebf9,stroke:#2f66c9
    style B fill:#f8edcc,stroke:#b38300
    style C fill:#ece6f8,stroke:#6b4fbb
    style D fill:#dcf2e7,stroke:#0e8f63
    style E fill:#fbead0,stroke:#b65f00
```

读图要点：

- 模型只在第 ③ 层。前后都是代码。更换模型时，其他层不变。
- 第 ② 层先收集证据，再让模型分析。这样能区分"查过，没有"和"没有查到"。
- 第 ④ 层的核对者不能是判断者。一项研究发现，在同一个上下文中让模型复查自己，净效果是负的（[来源 2](https://arxiv.org/abs/2610.10608)）。
- 局限：这是从公开案例归纳的结构，不是标准。Anthropic 的做法不同：它固定工具和数据权限，但不固定调查路径 [来源 3](https://claude.com/blog/how-anthropic-uses-claude-cybersecurity)。

> 🎯 打个比方：医院的化验流程不让一位医生从抽血到出院全部负责。仪器先筛查，专科医生看异常，另一位医生复核，关键决定由主治医生签字。类比的局限：病人不会故意让化验结果看起来正常，攻击者会。

### 3.2 领域之间怎样连接

```mermaid
flowchart TB
    subgraph A["① 知道有什么：资产和数据"]
        direction TB
        a1["📋 资产清单"]
        a2["🗄️ 分类分级<br/>标签"]
        a3["敏感数据检测<br/>校正标签"]
    end
    subgraph B["② 找出问题：测试"]
        direction TB
        b1["代码审计<br/>指出可疑的位置"]
        b2["渗透测试<br/>证实或反驳"]
    end
    subgraph C["③ 处理问题：修复"]
        direction TB
        c1["排序"]
        c2["修复"]
        c3["复测"]
    end
    subgraph D["④ 防止再次发生：运营"]
        direction TB
        d1["🚨 检测规则"]
        d2["告警分诊"]
    end
    subgraph E["⑤ 证明做到了：合规"]
        direction TB
        e1["📜 证据和缺口"]
        e2["✋ 人签字"]
        e3["缺口<br/>下一轮从 ① 开始"]
    end
    A ==>|"先测能碰到 L3 以上数据的对外接口"| B
    B ==>|"已证实的发现、请求和根因"| C
    C ==>|"PoC 变成攻击样本"| D
    D ==>|"全部过程的记录"| E
    style A fill:#e3ebf9,stroke:#2f66c9
    style B fill:#ece6f8,stroke:#6b4fbb
    style C fill:#fbead0,stroke:#b65f00
    style D fill:#dcf2e7,stroke:#0e8f63
    style E fill:#f8edcc,stroke:#b38300
```

读图要点：

- 每一层交给下一层的是结构化的数据，不是一份报告。
- 数据标签影响每一层：测试的顺序、修复的期限、告警能不能自动关闭、适用哪些法规。所以它错了，后面都会错。
- 局限：这是本方案的设计。没有找到一家公司公布整条线的测量结果。先连一段，证明有用，再连下一段。

连接要靠共同的编号和字段。最少需要这些：

| 从 | 到 | 传递什么 | 没有连起来时 |
|---|---|---|---|
| 分类分级 | 安全测试 | 接口能碰到的最高数据等级 | 平均用力，重要的接口没有测 |
| 代码审计 | 渗透测试 | [23 章](23-ai-for-security-testing.md) 3.2 的测试任务 | 审计结果没有人验证；测试盲目尝试 |
| 渗透测试 | 代码审计 | 三种结论、新发现的接口 | 同样的误报每次重复出现 |
| 渗透测试 | 检测规则 | 请求、时间、日志中的样子 | 修复之前，攻击者使用时没有人知道 |
| 敏感数据检测 | 分类分级 | 标签与内容不一致的字段 | 标签逐渐过时 |
| 线上事件 | 代码审计 | 根因、受影响的代码（AUD-16、DET-17） | 同类漏洞留在其他服务中 |
| 全部方向 | 合规 | 编号、时间、覆盖、例外 | 审计前重新制作材料 |

**共同的字段：** 资产编号、代码版本、接口、数据等级、控制编号、发现编号、责任人、状态、证据的位置。先统一这九个字段，再考虑购买平台。

**连接也带来新的风险：**

| 风险 | 做法 |
|---|---|
| 一个错误传到全部下游 | 每个交接点由代码检查字段和引文；标签可以撤销，下游能重新计算 |
| 一个 Agent 有全部权限 | 每一步使用独立的身份和上下文（IAM-01）；只传递数据，不传递凭证 |
| 上一步的输出含有注入 | 交接内容按来源的信任等级处理，不因为经过内部系统就提高（07 章 4.0） |
| 漏洞、标签和证据集中在一处 | 按 L3 以上保护；按角色授权；记录每次读取（AUD-11、DET-07） |

## 4. 给 AI 多大的自主权

五级，每次只升一级，每类任务单独计算。没有达到升级条件时停在原级。出现一次严重漏报时降一级。

| 级别 | AI 做什么 | 人做什么 | 升到下一级的条件（建议值） |
|---|---|---|---|
| 0 回放 | 处理历史数据 | 比较结论 | 200 条以上；包含真实攻击；漏报低于书面上限 |
| 1 影子 | 处理实时数据，结论不显示 | 照常工作 | 连续 4 周达标；费用可以接受 |
| 2 建议 | 给出结论和证据 | 决定每一条 | 分析员的不同意率低于 5%；已混入测试样本，分析员能发现错误建议 |
| 3 自动处理一小类 | 按代码中的条件处理 | 抽查，处理其余 | 抽查 3 个月没有严重漏报 |
| 4 自动响应 | 执行可撤销、有期限的动作 | 处理服务器、关键账号和不可逆动作 | 不再升级。R3 操作始终由人批准 |

> ⚠️ 警告：第 2 级最容易失效。人看到建议后，会跟随建议。证据和测量方法见 [07 Agent 与自动化](../scenarios/07-agent-automation.md) 5.3。

每个系统至少报告六个数字：漏报率和抽样方法、误报率、多次运行的一致性、交给人的比例、单次费用、从开始到完成的时间。只报告"节省多少时间"时，不能升级。

## 5. 费用和使用资格

### 5.1 费用

架构对费用的影响可以大于模型单价。

- Elastic 用专用流程处理一条 Windows 告警需要 0.69 美元，用带 14 个 Skill 的单一 Agent 需要 3.42 美元；后者的数字只来自五次运行〔自报〕。[来源 4](https://www.elastic.co/security-labs/agentic-soc-token-budget-architecture)
- 微软的自主调查 Agent，一次调查的中位数是 28 分钟和 2.04 美元〔自报〕。[来源 5](https://arxiv.org/abs/2605.20896)

估算方法：每天的告警数 × 规则过滤后的比例 × 单条费用。再加上人抽查的时间。先减少进入模型的告警，再换更便宜的模型。换模型后重新回放。

### 5.2 使用资格

2026 年，几家模型公司把最强的安全能力放进需要验证身份的计划。

- Anthropic 的计划写明，防御方向包括安全运营和事件响应；普通模型仍然可以分诊告警和评审代码。参加者要接受数据保留。[来源 6](https://www.anthropic.com/research/cyber-verification-program) OpenAI 有类似的计划。[来源 7](https://openai.com/index/trusted-access-for-cyber/)
- 云安全联盟的研究笔记记录了 2026 年 6 月和 8 月的两次中断，参加者事先没有得到通知。笔记建议把这种资格当作特权凭证管理，并准备替代方案。[来源 8](https://labs.cloudsecurityalliance.org/research/csa-research-note-gated-frontier-cyber-capability-20261030-c/)

| 要准备什么 | 做法 |
|---|---|
| 提前申请 | 事件发生后再申请来不及。指定负责人，登记到资产清单（GOV-01） |
| 数据保留 | 先确认日志和代码可以按对方的期限保存（DAT-04、AUD-01） |
| 备用模型 | 准备一个内部可运行的开放权重模型。每季度用同一组样本比较一次（建议值） |
| 没有模型时 | 每条流程写明手工做法，并演练一次（DET-18） |

## 6. 怎样看产品

### 6.1 九个问题

每个领域的第 4 节用同一种表拆解产品，第 5 节给出验收测试。采购前先问这九个问题：

| 问题 | 为什么问 | 不满意的回答 |
|---|---|---|
| 漏报率是多少，怎样抽样？ | 没有人看被关闭和没有报告的部分 | 只给准确率或精确率 |
| 谁标注了正确答案？ | 与自己的分析员一致，会复制他们的盲点 | "我们的专家" |
| 测试数据是什么时候的？ | 模型可能见过答案 | 教学应用，或者公开的旧漏洞 |
| 运行几次，最差一次是多少？ | 同一份输入，结果会变 | 只有一次，或者只有平均值 |
| 哪些没有检查？ | 抽样、上限和没有权限 | "全面覆盖" |
| 超过额度以后会怎样？ | 有的降级，有的静默跳过 | 不显示 |
| 谁证明发现？ | 发现者不能证明自己 | 同一个模型在同一个对话中复查 |
| 限制写在哪里？ | 提示中的限制可以被绕过 | "我们告诉模型不要这样做" |
| 我们的数据去哪里，用来训练吗？ | 日志、代码和漏洞都是敏感数据 | 默认同意，自己退出 |

### 6.2 拆解过的产品和项目

这张表由程序从各章第 4 节的"一眼对比"生成。列出不代表推荐。

<!-- sync:ai4s -->
| 领域 | 拆解的产品和项目（来源） |
|---|---|
| [23 AI 赋能安全测试](23-ai-for-security-testing.md) | ARTEX（中国，曾经开源）；Cairn（中国，开源）；CyberStrikeAI（中国，分支开源）；XBOW（美国，商业）；Aikido（比利时，商业）；NodeZero（美国，商业）；Strix（开源）；Shannon（开源）；PentAGI（开源） |
| [24 AI 赋能安全运营](24-ai-for-soc.md) | 微软告警分诊 Agent（美国，商业）；Google 分诊 Agent（美国，商业）；Dropzone（美国，商业）；CrowdStrike Charlotte（美国，商业）；Sublime（美国，商业）；Vigil（开源）；AiSOC（开源）；Tracecat（开源）；阿里云 Agentic SOC（中国，商业）；深信服、奇安信（中国，商业） |
| [25 AI 赋能代码安全](25-ai-for-code-security.md) | Codex Security（美国，商业）；Claude Security（美国，商业）；CodeMender（美国，预览）；Semgrep Multimodal（美国，商业）；Atlantis、Buttercup（竞赛系统，公开源码）；Copilot Autofix（美国，商业）；Snyk Agent Fix（商业）；Endor Labs AI SAST（美国，商业）；Socket（美国，商业）；四个开源审计 Skill（开源）；STRIDE GPT（开源）；CodeBuddy Security（中国，商业）；MonkeyScan（中国，商业） |
| [26 AI 赋能数据安全](26-ai-for-data-security.md) | Databricks 数据分类（美国，商业）；阿里云数据安全中心（中国，商业）；安恒 AiSort 和恒脑（中国，商业）；Cyera（商业）；Varonis（商业）；微软 Purview（美国，商业）；Nightfall（美国，商业）；OpenAI Privacy Filter（开源权重）；Presidio（开源） |
| [27 AI 赋能合规](27-ai-for-compliance.md) | Vanta（美国，商业）；CISO Assistant（开源加商业版）；Comp AI（开源加商业版）；OneTrust（美国，商业） |
| [28 AI 赋能终端、云、身份与网络](28-ai-for-infrastructure.md) | VirusTotal Code Insight（美国，Google）；Wiz Blue Agent（商业）；阿里云云安全中心（中国，商业）；微软 Entra 条件访问优化 Agent（美国，商业）；Opal Paladin（商业）；Cloudflare WAF（美国，商业）；雷池 SafeLine（中国，社区版加商业版） |
| [29 AI 赋能情报、响应、反欺诈与供应商](29-ai-for-threats-people.md) | Google 威胁情报 Agent 和暗网模块（美国，商业）；微软威胁情报 Agent（美国，商业）；Precisely 攻击面 Skill（企业自建，不出售）；AWS 事件响应调查 Agent（美国，商业）；Google Sec-Gemini 与 Timesketch（平台开源）；Reality Defender（商业）；蚂蚁数科 ZOLOZ（中国，商业）；KnowBe4 AIDA（商业）；Hoxhunt 的钓鱼 Agent（商业，内部实验）；Datadog BewAIre（美国，内部系统，部分预览）；Mercari 供应商评审助手（日本，内部系统） |

共 63 行。有的行包含几个相近的项目。

<!-- /sync -->

每个数字测的是什么，见 6.4 节。

### 6.3 可以直接参考的开源项目

| 项目 | 来自 | 许可 | 用来做什么 | 拆解 |
|---|---|---|---|---|
| [security-audit-skill](https://github.com/cloudflare/security-audit-skill) | Cloudflare | MIT | 六个阶段的代码审计 Skill | [25 章](25-ai-for-code-security.md) 4.2 |
| [skills](https://github.com/trailofbits/skills) | Trail of Bits | CC BY-SA 4.0 | 几十个审计、误报检查和补丁验证的 Skill | 25 章 4.2 |
| [slowmist-agent-security](https://github.com/slowmist/slowmist-agent-security) | 慢雾科技 | MIT | 审查要安装的 Skill、MCP、仓库和文档 | 25 章 4.2 |
| [openclaw-security-practice-guide](https://github.com/slowmist/openclaw-security-practice-guide) | 慢雾科技 | MIT | 写给高权限 Agent 的安全指南和每晚巡检 | [28 章](28-ai-for-infrastructure.md) 3.7 |
| [MCP-Security-Checklist](https://github.com/slowmist/MCP-Security-Checklist) | 慢雾科技 | MIT | MCP 服务端和客户端的检查清单 | [11 章](../security-domains/11-ai-supply-chain.md)的补充 |
| [claude-code-security-review](https://github.com/anthropics/claude-code-security-review) | Anthropic | MIT | 合并请求的安全评审 | 25 章 4.2 |
| [AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | 腾讯朱雀实验室 | Apache 2.0 | 扫描 Agent、MCP、Skill 和 AI 组件 | 没有拆解 |
| [buttercup](https://github.com/trailofbits/buttercup) | Trail of Bits | AGPL-3.0 | 自动找漏洞和写修复 | 25 章 4.7 |
| [timesketch](https://github.com/google/timesketch) | Google | Apache 2.0 | 事件时间线分析 | [29 章](29-ai-for-threats-people.md) 4.4 |
| [presidio](https://github.com/data-privacy-stack/presidio) | 社区，微软发起 | MIT | 检测和脱敏个人信息 | [26 章](26-ai-for-data-security.md) 4.7 |
| [ciso-assistant-community](https://github.com/intuitem/ciso-assistant-community) | intuitem | AGPL-3.0 | 合规平台，代码检查 AI 的回答 | [27 章](27-ai-for-compliance.md) 4.3 |

使用之前，先按 [11 章](../security-domains/11-ai-supply-chain.md)审查、固定版本，并阅读许可全文。安全工具也可能被投毒。

### 6.4 一个数字的证据身份

产品名称相同，不说明测的是同一个东西。引用一个效果数字之前，先写明六项：

| 项目 | 要写明什么 | 写不出时 |
|---|---|---|
| 被测对象 | 商业产品、开源项目、内部系统、研究原型、竞赛系统或通用模型 | 不放进比较表 |
| 版本或测评时间 | 产品版本；没有版本时写测评年月 | 写"没有说明版本" |
| 任务和样本来源 | 做什么任务，样本从哪里来，有多少 | 写"没有说明样本" |
| 指标定义 | 分子和分母，例如"与自己的分析员一致的比例" | 不写成"准确率" |
| 谁测的 | 自报、客户测量、竞争对手测或独立验证 | 按自报处理 |
| 下次要重验的结论 | 哪句话依赖这个数字 | 不能用它支持结论 |

第 23 至 29 章的"一眼对比"表中，每个效果数字后面写〔被测对象，谁测的〕，其余几项写在该产品的拆解小节。

- 被测对象不是商业产品时，不能用来说明商业产品的效果。这一格写"商业产品：未找到同口径测评"，数字留在拆解小节。
- 复核资料时，要重新打开原文，核对结论还成不成立。只更新"下次核对"的日期，不算重验。

## 7. 局限和没有找到的证据

- 公司数据多数是自己公布的。成功的案例更容易发表。
- 产品变化很快。各章写的是 2026 年 12 月查看的公开资料，没有试用产品。
- 没有找到：一家公司把全部领域连起来后的测量结果；AI 误关真实告警造成入侵的具名案例；EDR 中 AI 助手的独立测评。没有找到不代表没有。
- 领域的划分是本方案的选择。邮件安全在 [24 章](24-ai-for-soc.md)，物理安全和工业控制系统没有调研。
- 提到某个产品是为了说明做法，不是推荐，也不是否定。

## 8. 来源

截至 2026 年 12 月公开资料。安全架构师每季度核对一次；下次核对：2027 年 3 月。〔自报〕表示数字由发布者自己测量。〔二手〕表示没有打开原文。检索笔记见仓库 `docs/research/notes-ai-for-security.md`。

| 编号 | 来源 | 编号 | 来源 |
|---|---|---|---|
| 1 | NIST IR 8596 初稿，2025-12 | 5 | arXiv 2605.20896 |
| 2 | arXiv 2610.10608；一个公开数据集 | 6 | Anthropic 说明，2026-10 |
| 3 | Anthropic 博客，2026-05 | 7 | OpenAI 说明，2026-02 |
| 4 | Elastic 博客，2026-07 | 8 | 云安全联盟研究笔记，2026-10 |
