# P00 产品总览

> 适用范围：本章适用于了解、选择和试用本方案的安全产品。
> 责任角色：安全架构师（主责）；AI 平台团队、研发效能团队、采购（协同）
> 关联章节：[01 全景与威胁模型](../../solution/governance/01-landscape-threat-model.md)、[19 场景拆解与产品映射](../../solution/delivery/19-scenario-tooling.md)

## 1. 概述

安全方案说明"必须做到什么"。安全产品说明"用什么做到"。本部分介绍方案使用的全部 34 个组件，以及每个组件的 ADSS 产品。

三个词的含义不同：

| 词 | 含义 |
|---|---|
| 组件 | 方案中的一个能力位置，编号 K01 到 K34。编号不随实现变化 |
| ADSS 产品 | 本方案自己实现的最小版本（MVP），代码在仓库的 `tools/` 目录。每个产品有自己的命令，名称说明它的用途 |
| 业界产品 | 可以采购或引入的商业产品和开源项目，见 [P09 业界产品对照与选型](../market/P09-market.md) |

ADSS 产品有三个用途：

1. 验证部分控制机制能否写成程序，以及接口怎样设计。不能写成程序的要求，可以用章程、工单和签字作证据。无法定义可检查证据的要求，通常无法审计。
2. 选型时作为对照。采购产品至少要做到 MVP 做到的事。
3. 在没有采购之前，先用来检查文件和配置。

MVP 覆盖控制的程度：324 条控制中，32 条至少有一个产品完全做到，205 条只做到一部分，87 条没有产品。每个产品差什么，见产品页的"部分做到的控制"。2026 年 12 月由 AI 逐条对照代码核对，没有第三方复核。

单项控制的实现声明，不代表部署条件成立，也不代表相关业务风险已经得到端到端控制。整条路径的情况见第 1.1 节，没有产品的控制见第 1.2 节。

> ⚠️ 警告：ADSS 产品是单机演示级别，不能直接用于生产。每个产品页都写明局限。公共局限见 [P08 测试结果与生产化](../verification/P08-verification.md)第 4 节。产品也会带来新风险，见 [P10 产品自身的风险与落地难点](../risks/P10-risks-challenges.md)。

> 🎯 打个比方：MVP 像建筑的结构模型。它能证明梁柱怎样受力，也能让各专业对着同一个模型讨论。类比的局限：模型不承重。把它放大十倍，不会变成一座楼。

### 1.1 按风险路径看，验证到哪里

一条风险路径从入口走到损失，中间需要几项控制，还需要部署前提。只看单项控制，看不出整条路径能不能走通。下表先列第 19 章的三个样板和 [P08](../verification/P08-verification.md) 已有的实验。

<!-- sync:paths -->
| 风险路径 | 必要控制（MVP 做到的程度） | 必要的部署前提 | 已验证 | 没有验证 | 正常业务 | 结论 |
|---|---|---|---|---|---|---|
| **注入变成动作：外部邮件或工单让 Agent 外发数据**（样板 C；P08 第 2.3 节） | AGT-07（部分）、AGT-08（完全）、AGT-09（部分）、AGT-20（部分） | Agent 只能通过网关调用工具（没有验证）；每个工具的来源和操作等级登记正确（没有验证）；Agent 不能写工具的状态目录：沙箱、另一个系统用户，或状态放在服务端（没有验证） | 三个模型配置各 36 次：没有网关时两个配置各外发 8 次，有网关时都是 0 次；网关对每种来源和操作等级的裁决都与矩阵相同 | 真实网络中能不能绕过网关；审计日志集中保存 | 同一会话中的正常回信也被拒绝，要由人重新发起 | 只验证了机制 |
| **撤权后仍能查到文档**（样板 B） | APP-05（部分）、APP-17（完全） | 源系统的权限变更及时同步（没有验证）；提问者的身份来自企业登录（没有验证）；应用没有另外的缓存（没有验证） | 按权限和租户过滤检索结果；权限同步和文档下线后不再返回 | 真实源系统的同步延迟；应用自己的缓存 | 有权限的人能查到；没有测量回答质量 | 只验证了机制 |
| **没有独立评审的 AI 代码进入主干**（样板 A） | DEV-01（部分）、PDL-10（部分）、DEV-14（部分） | 代码平台把检查设为合并的必要条件（没有验证）；追加提交后，旧批准自动失效（没有验证）；一个人的多个账号已登记（没有验证） | 作者换一种写法也不能批准自己的变更；检查没有通过时，资产不能批准 | 真实代码平台上的合并规则；评审人是否真的看完变更 | 普通变更能通过检查；没有测量评审增加的时间 | 只验证了机制 |
| **不需要的个人信息进入模型**（样板 C） | DAT-06（部分） | 全部模型调用经过网关（没有验证）；业务系统先删除不需要的字段（没有验证） | 网关脱敏证件号后再发送 | 姓名和地址等没有固定格式的信息；字段是否必要的判断 | 脱敏后仍能调用；没有测量回答质量 | 只验证了机制 |
| **恶意组件被安装**（P08 第 2.2 节） | SCM-03（部分）、SCM-05（部分）、SCM-06（部分） | 终端只能从内部仓库安装（没有验证）；签名密钥与发布者分开保管（没有验证） | 自编样本：规则加大模型拒绝 13 / 13；只用规则漏报 4 个；内容被替换后拒绝安装 | 真实的恶意组件；终端策略能不能被绕过 | 9 个正常样本全部通过；877 个真实目录中 112 个要人工复核 | 只验证了机制 |
| **出事后停不下来**（样板 C；P08 第 2.8 节） | AGT-23（部分）、DET-16（部分）、IAM-14（部分） | 下游系统每次都校验令牌（没有验证）；值班人员随时可以执行处置（没有验证）；Agent 不能写工具的状态目录：沙箱、另一个系统用户，或状态放在服务端（没有验证） | 演示中，处置后网关拒绝调用，旧令牌和密钥不能使用；一次吊销全部令牌，复原后要重新签发 | 真实下游系统的吊销时间；队列中已经提交的动作 | 密钥可以复原；身份要重新签发，期间业务中断 | 只验证了机制 |

6 条路径中，结论是"已验证"的有 0 条。

<!-- /sync -->

- "已验证"只有在全部部署前提都验证过、必要控制都完全做到时才能写。
- "只验证了机制"：在本机用自编数据测过。企业要在自己的环境中验证部署前提。
- 第 19 章样板中的结果是演练假设，不算验证。

### 1.2 没有产品的控制由谁落实

没有产品的 87 条控制分成四类：由组织流程落实 47 条，依赖企业已有基础设施 26 条，MVP 明确不实现 14 条，有计划但未完成 0 条。没有产品不等于不需要做。

| 类别 | 含义 | 怎样查证据 | 控制 |
|---|---|---|---|
| 由组织流程落实 | 由人决定、签署、培训或复盘 | 章程、工单、签字、会议记录 | GOV-05、GOV-09、GOV-13、CMP-01、CMP-02、CMP-03、CMP-04、CMP-06、CMP-07、CMP-08、CMP-09、CMP-10、CMP-11、USE-02、USE-10、USE-11、USE-15、USE-17、DEV-19、DEV-21、AGT-22、AGT-25、BIZ-03、MDL-02、MDL-17、DAT-04、DAT-16、SCM-02、SCM-09、OUT-01、AUD-03、AUD-14、AUD-15、AUD-16、AUD-18、AUD-19、DET-01、DET-14、DET-18、PPL-01、PPL-02、PPL-03、PPL-06、PPL-07、PDL-03、PDL-23、CLD-45 |
| 依赖企业已有基础设施 | 在已有的平台中配置，例如 SIEM、存储、发布平台、代码平台和终端管理 | 平台的配置和日志 | USE-13、DEV-03、DEV-13、DEV-16、DEV-17、APP-03、APP-18、MDL-11、MDL-19、DAT-10、DAT-14、SCM-11、SCM-19、OUT-16、IAM-02、AUD-11、DET-07、DET-08、PDL-18、PDL-20、PDL-22、CLD-05、CLD-08、CLD-18、CLD-22、CLD-46 |
| MVP 明确不实现 | 可以写成程序，但是要写在具体的业务应用、数据管道或测试中，MVP 不做 | 应用的代码、测试和评估报告 | APP-08、APP-11、AGT-15、AGT-16、BIZ-04、DAT-09、DAT-12、DAT-13、OUT-02、OUT-04、OUT-06、AUD-23、DET-03、DET-06 |
| 有计划但未完成 | 已经写明由哪个产品实现，还没有做完 | 计划和完成日期 | 没有。现在没有任何一条写明了实现计划 |

一条控制可能需要几种办法，这里按主要的一种归类。归类由本方案的 AI 完成，没有第三方复核。

## 2. 产品全景

```mermaid
flowchart TB
    subgraph A["① 治理与准入 · 进来之前检查"]
        direction TB
        a1["资产、人员与业务<br/>K01 · K02 · K18 · K19 · K21 · K22"]
        a2["产研流程<br/>K20 · K23 · K24 · K25"]
        a3["供应链<br/>K03 · K04 · K05 · K28"]
        a4["基线、部署与配置<br/>K13 · K26 · K27 · K29 – K32"]
    end
    subgraph B["② 运行时 · 每次调用都执行"]
        direction TB
        b1["🪪 身份和密钥<br/>K11 · K12"]
        b2["🛡️ 模型与策略网关<br/>K06 · K07"]
        b3["内容安全<br/>K08 · K09 · K10"]
        b4["🧱 隔离与出站<br/>K14 · K15"]
    end
    subgraph C["③ 共用底座"]
        direction TB
        c1[("🗄️ 状态库")]
        c2["📜 审计日志<br/>哈希链"]
        c3["模型后端<br/>可换模型"]
    end
    subgraph D["④ 观测与响应"]
        direction TB
        d1["🚨 检测与响应<br/>K16 · K33 · K34 · UC-01 至 UC-54"]
        d2["✋ 止损编排<br/>K17 · 停用 ② 中的对象"]
        d3["只读控制台"]
    end
    A ==>|"已批准的资产编号"| B
    B ==>|"每个决定一条事件"| C
    C ==>|"按时间窗口关联"| D
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#e3ebf9,stroke:#2f66c9
    style C fill:#f8edcc,stroke:#b38300
    style D fill:#fbead0,stroke:#b65f00
```

读图要点：

- 产品通过两样东西联动：资产编号和事件。没有批准的资产拿不到身份；没有身份就不能调用模型。
- 止损编排（K17）把结果送回第 ② 层：停用 Agent、身份、密钥、模型、组件或数据源。它不依赖 Agent 配合。
- 控制台只读。批准和处置只能由本人在终端完成，Agent 没有入口。
- 局限：全部状态在一台机器上。能改写状态目录的人，能改写全部结论。

## 3. 产品目录

"阶段"是 4+1 控制模型的阶段。"命令"写程序和任务，用空格分开，例如 `component-trust scan`。只有一项任务的程序只写名称。

### 3.1 治理、人员与业务产品

详细介绍：[P01 资产、人员与业务产品](../governance/P01-governance-people.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K01 | [AI 资产与准入平台](../governance/P01-governance-people.md#k01) | 登记每个 AI 资产，计算等级，并按等级要求批准人 | 治理 | `ai-asset-registry` |
| K02 | [影子 AI 发现](../governance/P01-governance-people.md#k02) | 从日志和员工电脑中找出未批准的 AI 服务和组件，查出受影响的人和设备 | 治理、观测 | `endpoint-inventory` |
| K18 | [AI 决策记录与质检](../governance/P01-governance-people.md#k18) | 记录 AI 参与的每个决定，并让人的复核真正有效 | 约束、观测 | `decision-review` |
| K19 | [AI 内容标识](../governance/P01-governance-people.md#k19) | 为 AI 生成的内容加上看得见和机器可读的标识 | 约束 | `content-labeling` |
| K21 | [反钓鱼分析与上报](../governance/P01-governance-people.md#k21) | 分析可疑邮件，管理上报，生成钓鱼演练 | 观测、响应 | `phishing-response` |
| K22 | [高风险操作带外核验](../governance/P01-governance-people.md#k22) | 付款、改账户和重置凭证之前，用另一条渠道核实 | 约束 | `action-verification` |

### 3.2 产研流程产品

详细介绍：[P02 产研流程产品](../development/P02-development.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K24 | [需求与设计安全评审](../development/P02-development.md#k24) | 从需求文档提取事实，用固定规则找出安全缺口 | 准入 | `development-review design` |
| K25 | [原型与生成应用检查](../development/P02-development.md#k25) | 在原型接触真实用户之前，检查最常见的开放错误 | 准入 | `development-review prototype` |
| K23 | [AI 变更安全闸门](../development/P02-development.md#k23) | 检查 AI 参与的代码变更，指出需要第二个人看的地方 | 准入 | `development-review changes` |
| K20 | [AI 代码审计工作台](../development/P02-development.md#k20) | 多个模型审计同一份代码，人确认，再签字 | 准入 | `development-review code`、`development-review merge-request` |

### 3.3 供应链产品

详细介绍：[P03 供应链产品](../supply-chain/P03-supply-chain.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K03 | [AI 组件准入扫描器](../supply-chain/P03-supply-chain.md#k03) | 在安装之前扫描 Skill、MCP、规则文件和模型文件 | 准入 | `component-trust scan`、`component-trust scan-model`、`component-trust package`、`component-trust verdicts`、`component-trust package-proxy-rules` |
| K04 | [内部制品仓库与 MCP 注册中心](../supply-chain/P03-supply-chain.md#k04) | 企业内部的组件市场：Skill、Claude Code 插件和 MCP Server 的上架评审、签名、按适用范围安装、回滚和撤销 | 准入、响应 | `component-trust registry`、`component-trust marketplace`、`component-trust install`、`component-trust check-installed-skills` |
| K28 | [外部 Agent 准入评估](../supply-chain/P03-supply-chain.md#k28) | 评估外部 AI Agent：问卷、程序包检查和受监视的试运行 | 准入 | `agent-assessment admission` |
| K05 | [红队与评估流水线](../supply-chain/P03-supply-chain.md#k05) | 用攻击样本测试模型、护栏和 Agent，并防止退步 | 准入、观测 | `agent-assessment safety-regression`、`agent-assessment scanner-accuracy`、`agent-assessment acceptance` |

### 3.4 运行时产品

详细介绍：[P04 运行时产品](../runtime/P04-runtime.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K06 | [模型调用网关](../runtime/P04-runtime.md#k06) | 所有模型调用的唯一入口：认证、模型白名单、脱敏、额度和日志 | 约束 | `model-gateway` |
| K07 | [Agent 工具策略网关](../runtime/P04-runtime.md#k07) | 决定 Agent 的每次工具调用能不能执行 | 约束、响应 | `tool-gateway mcp`、`tool-gateway policy`、`tool-gateway shared-mcp`、`tool-gateway approvals`、`tool-gateway platform-decisions` |
| K08 | [内容护栏与违规意图识别](../runtime/P04-runtime.md#k08) | 检查进入模型和离开模型的文本 | 约束 | `content-protection guard`、`content-protection intent`、`content-protection content-policy`、`content-protection gateway-guardrails` |
| K09 | [RAG 访问安全层](../runtime/P04-runtime.md#k09) | 让 RAG 只返回提问者有权看的内容，并隔离不可信来源 | 约束 | `content-protection retrieval` |
| K10 | [敏感数据识别与 DLP](../runtime/P04-runtime.md#k10) | 识别敏感数据和公司代码，并生成可用的脱敏数据 | 约束 | `content-protection sensitive-data` |
| K11 | [密钥管理与密钥扫描](../runtime/P04-runtime.md#k11) | 保管 AI 应用的密钥，并检查密钥在哪里、谁在用、有没有泄露 | 约束、响应 | `credential-management` |
| K12 | [非人类身份与短期凭证](../runtime/P04-runtime.md#k12) | 给每个 Agent 一个身份，签发短期、限定用途的令牌 | 约束、响应 | `nonhuman-identity agent`、`nonhuman-identity offboarding`、`nonhuman-identity company-login`、`nonhuman-identity person-rights`、`nonhuman-identity application-grants`、`incident-response agent-risk` |
| K14 | [一次性执行沙箱](../runtime/P04-runtime.md#k14) | 在用完即弃的环境中运行 Agent 和不可信的程序 | 约束 | `execution-isolation sandbox` |
| K15 | [出站控制与终端检测](../runtime/P04-runtime.md#k15) | 默认拒绝出站，只放行每个 Agent 需要的域名 | 约束、观测 | `execution-isolation egress`、`credential-proxy` |

### 3.5 基线、部署与配置检查产品

详细介绍：[P05 基线、部署与配置检查产品](../posture/P05-posture.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K13 | [研发 Agent 基线管理](../posture/P05-posture.md#k13) | 用一份公司策略生成编码 Agent 的托管配置，并检查漂移 | 约束 | `configuration-checks baseline`、`development-review coding-standard` |
| K30 | [AI 账号与浏览器管控](../posture/P05-posture.md#k30) | 让员工只能用公司账号访问 AI，并管住浏览器助手 | 约束、观测 | `configuration-checks baseline`、`configuration-checks client-access` |
| K31 | [Agent 运行环境体检](../posture/P05-posture.md#k31) | 从 Agent 的位置实测：它能拿到什么凭证，能到达哪里 | 准入 | `configuration-checks runtime`、`configuration-checks personal-agent` |
| K32 | [云端研发环境检查](../posture/P05-posture.md#k32) | 检查仓库中会自动执行的配置，以及 CI 中的 AI Agent | 准入 | `configuration-checks cloud-development` |
| K26 | [AI 部署与行为基线检查](../posture/P05-posture.md#k26) | 检查 AI 应用的部署边界，并比对它的实际行为 | 准入、观测 | `configuration-checks repository`、`configuration-checks deployment`、`configuration-checks component-vulnerabilities`、`configuration-checks behaviour-drift` |
| K27 | [AI 工作流编排审计](../posture/P05-posture.md#k27) | 检查 Dify 和 n8n 工作流中从外部输入到危险节点的路径 | 准入 | `configuration-checks workflow` |
| K29 | [AI 网关配置审计](../posture/P05-posture.md#k29) | 检查自建 AI 网关的配置、版本和在线行为 | 准入 | `configuration-checks model-gateway` |

### 3.6 观测与响应产品

详细介绍：[P06 检测与响应产品](../detection-response/P06-detect-respond.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K16 | [AI 遥测与 SIEM 检测](../detection-response/P06-detect-respond.md#k16) | 把全部产品的事件关联起来，找出攻击和异常 | 观测 | `incident-response detection`、`incident-response triage` |
| K33 | [员工 AI 违规意图识别](../detection-response/P06-detect-respond.md#k33) | 关联一名员工的多个 AI 会话，发现不符合公司规范的行为。只告警，不拦截 | 观测 | `incident-response violation-cases` |
| K34 | [入侵诱饵与诱饵凭证](../detection-response/P06-detect-respond.md#k34) | 发放没有权限的诱饵凭证，并提供一个网页诱饵。有人碰它们，就告警。没有遇到过真实的攻击者 | 观测 | `intrusion-decoys credentials`、`intrusion-decoys example`、`intrusion-decoys bundle`、`intrusion-decoys serve`、`intrusion-decoys probe`、`intrusion-decoys collect`、`intrusion-decoys report` |
| K17 | [Agent 事件止损编排](../detection-response/P06-detect-respond.md#k17) | 按剧本止损，先显示计划，再由有权限的人执行 | 响应 | `incident-response containment` |

### 3.7 公共入口

这些命令服务全部产品，不属于单个组件。

| 命令 | 做什么 |
|---|---|
| `reviewer-directory` | 登记批准人和评审人的身份与口令，处理离职和调岗 |
| `coding-agent-hooks` | 由 Claude Code 和 Codex 调用：安装、写入或加载组件之前扫描；修改流水线和控制 Agent 的设置之前询问；写完代码后按规范检查。`--dispute` 登记误报申诉；`--status` 查看事件送到哪里 |
| `security-dashboard` | 在本机网页中查看全部产品的状态，只读 |

检查类命令的结果和检测告警可以送到公司的系统。设置变量 `RESULT_OUTLET` 即可，做法见 `tools/README.md`。

采购还是自研，见 [P09 业界产品对照与选型](../market/P09-market.md)第 5 节。

> ⚠️ 警告：这些工具的状态保存在本机文件中。能写状态目录的 Agent 可以改掉批准、停止和下线的记录，命令和接口的身份检查拦不住它。Agent **必须**在沙箱中或用另一个系统用户运行，或者把状态放在它够不到的服务器上。

## 4. 按场景选工具

先找到自己的场景，再看状态。

| 状态 | 含义 |
|---|---|
| 可以试点部署 | 仓库中有部署文件和启动步骤。不表示在真实的企业中验证过 |
| 只有检查或库 | 命令可以运行，但是没有部署目录。常驻运行、备份和升级要自己安排 |
| 没有答案 | 没有工具能做到。方案最多给出管理要求 |

"局限"一栏链接到产品小节，已知的不足写在那里的"局限"一行。

| 场景 | 用哪些工具 | 现在的状态 | 部署 | 局限 |
|---|---|---|---|---|
| 员工用公司账号，经一个入口使用模型 | `content-protection`、`nonhuman-identity`，加上开源的 LiteLLM | 可以试点部署 | `tools/deploy/services/litellm-gateway` | [模型调用网关](../runtime/P04-runtime.md#k06)、[内容护栏与违规意图识别](../runtime/P04-runtime.md#k08)、[非人类身份与短期凭证](../runtime/P04-runtime.md#k12) |
| 自建的应用和 Agent 经一个网关调用模型，按应用限制模型、数据和用量 | `model-gateway`、`credential-management`、`nonhuman-identity`、`ai-asset-registry` | 可以试点部署 | `tools/deploy/services/model-gateway` | [模型调用网关](../runtime/P04-runtime.md#k06)、[密钥管理与密钥扫描](../runtime/P04-runtime.md#k11)、[非人类身份与短期凭证](../runtime/P04-runtime.md#k12) |
| 管住 Agent 能用哪些工具和 API，危险操作由人批准 | `tool-gateway`、`nonhuman-identity`、`credential-proxy` | 可以试点部署 | `tools/deploy/services/shared-mcp-gateway` | [Agent 工具策略网关](../runtime/P04-runtime.md#k07)、[非人类身份与短期凭证](../runtime/P04-runtime.md#k12)、[出站控制与终端检测](../runtime/P04-runtime.md#k15) |
| 员工和 CI 只从公司的代理安装 npm 包 | `component-trust`，加上开源的 Verdaccio | 可以试点部署 | `tools/deploy/services/package-proxy` | [AI 组件准入扫描器](../supply-chain/P03-supply-chain.md#k03) |
| 盘点员工电脑上的 AI，查出受影响的人和设备 | `endpoint-inventory`、`ai-asset-registry` | 可以试点部署 | `tools/deploy/workstation/jamf` | [影子 AI 发现](../governance/P01-governance-people.md#k02)、[AI 资产与准入平台](../governance/P01-governance-people.md#k01) |
| 让编码 Agent 遵守公司的规范和设置 | `development-review`、`configuration-checks` | 可以试点部署 | `tools/deploy/workstation/jamf` | [研发 Agent 基线管理](../posture/P05-posture.md#k13) |
| 在员工电脑的浏览器中阻断没有批准的 AI 网站和扩展，要求 Claude Code 和 Codex 用公司账号登录 | `configuration-checks` | 可以试点部署 | `tools/deploy/workstation/jamf` | [AI 账号与浏览器管控](../posture/P05-posture.md#k30) |
| 审计每个合并请求的代码 | `development-review` | 可以试点部署 | `tools/deploy/services/merge-request-audit` | [AI 代码审计工作台](../development/P02-development.md#k20) |
| 用诱饵发现入侵者 | `intrusion-decoys`、`incident-response` | 可以试点部署 | `tools/deploy/services/intrusion-decoys` | [入侵诱饵与诱饵凭证](../detection-response/P06-detect-respond.md#k34) |
| 建公司内部的 Skill、MCP 和插件市场 | `component-trust` | 只有检查或库 | 没有部署目录 | [内部制品仓库与 MCP 注册中心](../supply-chain/P03-supply-chain.md#k04) |
| 安装之前扫描 Skill、MCP 和插件 | `component-trust`、`coding-agent-hooks` | 只有检查或库 | 没有部署目录。流水线模板：`tools/deploy/pipelines/github/github-component-scan.yml`、`tools/deploy/pipelines/gitlab/gitlab-component-scan.yml` | [AI 组件准入扫描器](../supply-chain/P03-supply-chain.md#k03) |
| 只允许员工用公司账号访问 AI，在公司的网络出口阻断没有批准的服务 | `configuration-checks`、`endpoint-inventory` | 只有检查或库 | 没有部署目录。工具只生成代理规则和域名清单，由公司的代理执行。限制公司账号时，代理要能解密 TLS | [AI 账号与浏览器管控](../posture/P05-posture.md#k30)、[影子 AI 发现](../governance/P01-governance-people.md#k02) |
| 阻断 AI 会议机器人的网站，查出它们拿到的日历权限 | `configuration-checks`、`endpoint-inventory`、`nonhuman-identity` | 只有检查或库 | 没有部署目录。浏览器的阻断清单用上面 `tools/deploy/workstation/jamf` 的步骤下发 | [AI 账号与浏览器管控](../posture/P05-posture.md#k30)、[影子 AI 发现](../governance/P01-governance-people.md#k02)、[非人类身份与短期凭证](../runtime/P04-runtime.md#k12) |
| 保管模型密钥，应用不直接持有它 | `credential-management`、`model-gateway` | 只有检查或库 | 没有单独的部署目录。经自研网关使用密钥时，用 `tools/deploy/services/model-gateway` | [密钥管理与密钥扫描](../runtime/P04-runtime.md#k11)、[模型调用网关](../runtime/P04-runtime.md#k06) |
| 查出哪些外部 AI 应用能读员工的邮箱和网盘 | `nonhuman-identity` | 只有检查或库 | 没有部署目录 | [非人类身份与短期凭证](../runtime/P04-runtime.md#k12) |
| 检查仓库、部署文件和 Agent 的运行环境 | `configuration-checks` | 只有检查或库 | 没有部署目录。流水线模板：`tools/deploy/pipelines/github/github-configuration-checks.yml`、`tools/deploy/pipelines/gitlab/gitlab-configuration-checks.yml` | [AI 部署与行为基线检查](../posture/P05-posture.md#k26)、[云端研发环境检查](../posture/P05-posture.md#k32)、[Agent 运行环境体检](../posture/P05-posture.md#k31) |
| 在隔离环境中运行 Agent 和不可信的程序 | `execution-isolation` | 只有检查或库 | 没有部署目录 | [一次性执行沙箱](../runtime/P04-runtime.md#k14)、[出站控制与终端检测](../runtime/P04-runtime.md#k15) |
| 发现攻击，停下出事的 Agent | `incident-response` | 只有检查或库 | 没有部署目录 | [AI 遥测与 SIEM 检测](../detection-response/P06-detect-respond.md#k16)、[Agent 事件止损编排](../detection-response/P06-detect-respond.md#k17) |
| 限制办公软件自带的 AI | 没有 | 没有答案 | 没有 | 来源：[第 19 章](../../solution/delivery/19-scenario-tooling.md) 4.1 节的"SaaS 内嵌 AI"。能用的管理办法见[第 04 章](../../solution/scenarios/04-employee-ai-assistants.md) |
| 让 AI 查询数据库时，每个人只得到自己有权看的数据 | 没有 | 没有答案 | 没有 | 来源：`docs/research/gap-analysis-2026-12-26.md` 第 4 节的"智能问数、数据 Agent" |

- 表中没有列出全部场景。**没有列出，不等于"没有答案"。** 例如，下面这些也有工具：[知识库按提问者的权限回答](../runtime/P04-runtime.md#k09)、[付款前用另一条渠道核实](../governance/P01-governance-people.md#k22)、[上报钓鱼邮件](../governance/P01-governance-people.md#k21)、[复核 AI 参与的决定](../governance/P01-governance-people.md#k18)、[标识 AI 生成的内容](../governance/P01-governance-people.md#k19)、[检查 Dify 和 n8n 工作流](../posture/P05-posture.md#k27)、[评估外部 Agent](../supply-chain/P03-supply-chain.md#k28)和[红队测试](../supply-chain/P03-supply-chain.md#k05)。全部产品见第 3 节。
- 本仓库有两个 AI 网关，请求只经过其中一个。怎么选，见仓库的 `tools/deploy/README.md`。
- 只想先知道公司在用哪些 AI，不需要 Jamf。用现有的代理或 DNS 日志运行 `endpoint-inventory report <代理日志>`，见[影子 AI 发现](../governance/P01-governance-people.md#k02)。
- 想在一小时内看到结果，先用"检查仓库、部署文件和 Agent 的运行环境"。它只读，不需要部署服务。
- 要上线一个能操作系统的 Agent，身份、裁决和隔离缺一不可。所以表中"管住 Agent"和"隔离环境"两行要一起用。
- 诱饵只能发现入侵。防止入侵要先做六件基础工作，其中两件在本方案中没有对应的控制，见[第 19 章](../../solution/delivery/19-scenario-tooling.md) 8.1 节。
- 每个部署目录需要准备什么，见仓库的 `tools/deploy/README.md`。

本表决定一个场景用哪些工具、现在到什么状态。[第 19 章](../../solution/delivery/19-scenario-tooling.md)第 10 节的矩阵决定哪类业务在什么条件下需要哪个组件。建设的先后见同一章第 11 节。

## 5. 快速开始

需要 [uv](https://docs.astral.sh/uv/)。

```bash
cd tools && uv sync
uv run python examples/lifecycle.py --llm off               # 从需求到事件处置的完整演示
uv run configuration-checks deployment samples/deploy/bad   # 试一个检查
uv run configuration-checks runtime                         # 体检当前环境，不显示凭证的值
uv run pytest -q                                            # 自动化测试，不联网
```

使用自己的 OpenAI 兼容端点：

```bash
export ADSS_LLM_BASE_URL=http://127.0.0.1:3425/v1
export ADSS_LLM_MODELS=模型1,模型2          # 前一个失败时使用下一个
```

> 💡 注意：`component-trust scan`、`development-review code` 和 `development-review design` 默认调用大模型。被检查的内容会发送给模型服务，发送前先脱敏。没有批准的模型服务时，`component-trust scan` 使用 `--llm off`。

## 6. 统一的设计规则

全部产品遵守同一组规则。

| 规则 | 实现 | 理由 |
|---|---|---|
| 事实由模型提取，风险由规则计算 | 设计评审中，模型只填写输入、操作和引文；等级由固定规则得出 | 文档中的注入不能直接改变结论 |
| 引文必须在原文中 | 审计发现、设计事实都核对逐字引文；找不到就丢弃或标记 | 过滤编造的发现 |
| 大模型只能加严 | 模型不能删除规则的发现 | 被检查的内容能影响模型 |
| 失败时从严 | 模型、沙箱或日志不可用时，不给出"通过" | 没有检查不等于没有问题 |
| 先脱敏，再外发 | 所有送往模型的文本先脱敏 | 安全产品不能成为泄露通道 |
| 人必须在终端 | 批准时检查终端和本人口令 | Agent 能运行命令，但是不能回答口令 |
| 两人原则写进代码 | 责任人不能批准自己的资产；发布者不能评审自己的组件；发起人不能批准自己的变更 | 流程靠系统执行，不靠自觉 |

## 7. 本部分的其他章节

| 章节 | 内容 |
|---|---|
| [P07 核心产品详细设计](../design/P07-core-design.md) | K03 扫描器、K07 策略网关和 K08 护栏的规则、裁决顺序和策略示例 |
| [P08 测试结果与生产化](../verification/P08-verification.md) | 自动化测试、真实模型测试、公共局限、从 MVP 到生产的顺序 |
| [P09 业界产品对照与选型](../market/P09-market.md) | 市场格局、34 个组件的商业和开源产品、国内厂商、选型检查项 |
| [P10 产品自身的风险与落地难点](../risks/P10-risks-challenges.md) | 员工使用 AI 的全部方面、每个产品带来的风险和难点、行业痛点、引入前的 12 个问题 |
