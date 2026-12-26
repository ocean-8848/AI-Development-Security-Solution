# P00 产品总览

> 适用范围：本章适用于了解、选择和试用本方案的安全产品。
> 责任角色：安全架构师（主责）；AI 平台团队、研发效能团队、采购（协同）
> 关联章节：[01 全景与威胁模型](../chapters/01-landscape-threat-model.md)、[19 场景拆解与产品映射](../chapters/19-scenario-tooling.md)

## 1. 概述

安全方案说明"必须做到什么"。安全产品说明"用什么做到"。本部分介绍方案使用的全部 33 个组件，以及每个组件的 ADSS 产品。

三个词的含义不同：

| 词 | 含义 |
|---|---|
| 组件 | 方案中的一个能力位置，编号 K01 到 K33。编号不随实现变化 |
| ADSS 产品 | 本方案自己实现的最小版本（MVP），代码在仓库的 `tools/` 目录。全部产品共用一个命令 `adss` |
| 业界产品 | 可以采购或引入的商业产品和开源项目，见 [P09 业界产品对照与选型](P09-market.md) |

ADSS 产品有三个用途：

1. 验证控制要求能否写成程序。写不成程序的要求，通常也无法审计。
2. 选型时作为对照。采购产品至少要做到 MVP 做到的事。
3. 在没有采购之前，先用来检查文件和配置。

MVP 覆盖控制的程度：323 条控制中，47 条至少有一个产品完全做到，177 条只做到一部分，99 条没有产品。每个产品差什么，见产品页的"部分做到的控制"。2026 年 12 月由 AI 逐条对照代码核对，没有第三方复核。

> ⚠️ 警告：ADSS 产品是单机演示级别，不能直接用于生产。每个产品页都写明局限。公共局限见 [P08 测试结果与生产化](P08-verification.md)第 4 节。产品也会带来新风险，见 [P10 产品自身的风险与落地难点](P10-risks-challenges.md)。

> 🎯 打个比方：MVP 像建筑的结构模型。它能证明梁柱怎样受力，也能让各专业对着同一个模型讨论。类比的局限：模型不承重。把它放大十倍，不会变成一座楼。

## 2. 产品全景

```mermaid
flowchart TB
    subgraph A["① 治理与准入 · 进来之前检查"]
        direction TB
        a1["治理、人员与业务<br/>K01 · K02 · K18 · K19 · K21 · K22"]
        a2["产研流程<br/>K20 · K23 · K24 · K25"]
        a3["供应链<br/>K03 · K04 · K05 · K28"]
        a4["基线、部署与配置<br/>K13 · K26 · K27 · K29 – K32"]
    end
    subgraph B["② 运行时 · 每次调用都执行"]
        direction TB
        b1["🪪 身份和密钥<br/>K11 · K12"]
        b2["🛡️ 网关<br/>K06 · K07"]
        b3["内容<br/>K08 · K09 · K10"]
        b4["🧱 隔离<br/>K14 · K15"]
    end
    subgraph C["③ 共用底座"]
        direction TB
        c1[("🗄️ 状态库")]
        c2["📜 审计日志<br/>哈希链"]
        c3["模型后端<br/>可换模型"]
    end
    subgraph D["④ 观测与响应"]
        direction TB
        d1["🚨 检测 K16 · K33<br/>UC-01 至 UC-18"]
        d2["✋ 处置 K17<br/>停用 ② 中的对象"]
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
- 处置（K17）把结果送回第 ② 层：停用 Agent、身份、密钥、模型、组件或数据源。它不依赖 Agent 配合。
- 控制台只读。批准和处置只能由本人在终端完成，Agent 没有入口。
- 局限：全部状态在一台机器上。能改写状态目录的人，能改写全部结论。

## 3. 产品目录

"阶段"是 4+1 控制模型的阶段。"命令"是 `adss` 的子命令。

### 3.1 治理、人员与业务产品

详细介绍：[P01 治理、人员与业务产品](P01-governance-people.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K01 | [AI 资产与准入平台](P01-governance-people.md#k01) | 登记每个 AI 资产，计算等级，并按等级要求批准人 | 治理 | `asset` |
| K02 | [影子 AI 发现](P01-governance-people.md#k02) | 从日志中找出未批准的 AI 服务和使用者 | 治理、观测 | `shadow` |
| K18 | [决策记录与质检平台](P01-governance-people.md#k18) | 记录 AI 参与的每个决定，并让人的复核真正有效 | 约束、观测 | `decision` |
| K19 | [内容标识](P01-governance-people.md#k19) | 为 AI 生成的内容加上看得见和机器可读的标识 | 约束 | `label` |
| K21 | [反钓鱼与上报](P01-governance-people.md#k21) | 分析可疑邮件，管理上报，生成钓鱼演练 | 观测、响应 | `phish` |
| K22 | [关键操作带外核验](P01-governance-people.md#k22) | 付款、改账户和重置凭证之前，用另一条渠道核实 | 约束 | `verify` |

### 3.2 产研流程产品

详细介绍：[P02 产研流程产品](P02-development.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K24 | [设计评审助手](P02-development.md#k24) | 从需求文档提取事实，用固定规则找出安全缺口 | 准入 | `design-review` |
| K25 | [原型与生成应用检查](P02-development.md#k25) | 在原型接触真实用户之前，检查最常见的开放错误 | 准入 | `proto-check` |
| K23 | [AI 变更闸门](P02-development.md#k23) | 检查 AI 参与的代码变更，指出需要第二个人看的地方 | 准入 | `pr-gate` |
| K20 | [AI 审计工作台](P02-development.md#k20) | 多个模型审计同一份代码，人确认，再签字 | 准入 | `audit`、`mr-audit` |

### 3.3 供应链产品

详细介绍：[P03 供应链产品](P03-supply-chain.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K03 | [AI 组件准入扫描器](P03-supply-chain.md#k03) | 在安装之前扫描 Skill、MCP、规则文件和模型文件 | 准入 | `scan`、`model-scan` |
| K04 | [内部制品仓库与 MCP 注册中心](P03-supply-chain.md#k04) | 企业内部的 Skill 市场：上架评审、签名、按适用范围安装、回滚和撤销 | 准入、响应 | `registry`、`install`、`status` |
| K28 | [外部 Agent 准入](P03-supply-chain.md#k28) | 评估外部 AI Agent：问卷、程序包检查和受监视的试运行 | 准入 | `agent-admit` |
| K05 | [红队与评估流水线](P03-supply-chain.md#k05) | 用攻击样本测试模型、护栏和 Agent，并防止退步 | 准入、观测 | `redteam`、`eval` |

### 3.4 运行时产品

详细介绍：[P04 运行时产品](P04-runtime.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K06 | [模型网关](P04-runtime.md#k06) | 所有模型调用的唯一入口：认证、模型白名单、脱敏、额度和日志 | 约束 | `modelgw` |
| K07 | [策略网关](P04-runtime.md#k07) | 决定 Agent 的每次工具调用能不能执行 | 约束、响应 | `gate`、`approvals`、`mcphub`、`gateplug` |
| K08 | [护栏](P04-runtime.md#k08) | 检查进入模型和离开模型的文本 | 约束 | `guard`、`guard-hooks`、`contentpolicy`、`intent` |
| K09 | [RAG 安全层](P04-runtime.md#k09) | 让 RAG 只返回提问者有权看的内容，并隔离不可信来源 | 约束 | `rag` |
| K10 | [DLP 与敏感数据识别](P04-runtime.md#k10) | 识别敏感数据和公司代码，并生成可用的脱敏数据 | 约束 | `dlp` |
| K11 | [密钥管理与密钥扫描](P04-runtime.md#k11) | 保管 AI 应用的密钥，并检查密钥在哪里、谁在用、有没有泄露 | 约束、响应 | `secrets` |
| K12 | [身份与短期凭证](P04-runtime.md#k12) | 给每个 Agent 一个身份，签发短期、限定用途的令牌 | 约束、响应 | `id`、`oidc` |
| K14 | [一次性沙箱](P04-runtime.md#k14) | 在用完即弃的环境中运行 Agent 和不可信的程序 | 约束 | `sandbox` |
| K15 | [出站控制与终端检测](P04-runtime.md#k15) | 默认拒绝出站，只放行每个 Agent 需要的域名 | 约束、观测 | `egress`、`cred-proxy` |

### 3.5 基线、部署与配置检查产品

详细介绍：[P05 基线、部署与配置检查产品](P05-posture.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K13 | [研发 Agent 基线管理](P05-posture.md#k13) | 用一份公司策略生成编码 Agent 的托管配置，并检查漂移 | 约束 | `baseline`、`code-standard` |
| K30 | [AI 账号与浏览器管控](P05-posture.md#k30) | 让员工只能用公司账号访问 AI，并管住浏览器助手 | 约束、观测 | `baseline` |
| K31 | [Agent 运行环境体检](P05-posture.md#k31) | 从 Agent 的位置实测：它能拿到什么凭证，能到达哪里 | 准入 | `runtime` |
| K32 | [云端研发环境检查](P05-posture.md#k32) | 检查仓库中会自动执行的配置，以及 CI 中的 AI Agent | 准入 | `cloud-check` |
| K26 | [AI 部署与行为基线检查](P05-posture.md#k26) | 检查 AI 应用的部署边界，并比对它的实际行为 | 准入、观测 | `posture`、`deploy-check`、`ai-vuln`、`behaviour` |
| K27 | [工作流编排审计](P05-posture.md#k27) | 检查 Dify 和 n8n 工作流中从外部输入到危险节点的路径 | 准入 | `workflow-check` |
| K29 | [AI 网关配置审计](P05-posture.md#k29) | 检查自建 AI 网关的配置、版本和在线行为 | 准入 | `gateway-check` |

### 3.6 观测与响应产品

详细介绍：[P06 观测与响应产品](P06-detect-respond.md)

| 编号 | 产品 | 做什么 | 阶段 | 命令 |
|---|---|---|---|---|
| K16 | [AI 遥测与 SIEM 检测](P06-detect-respond.md#k16) | 把全部产品的事件关联起来，找出攻击和异常 | 观测 | `siem`、`triage` |
| K33 | [违规意图识别](P06-detect-respond.md#k33) | 关联一名员工的多个 AI 会话，发现不符合公司规范的行为。只告警，不拦截 | 观测 | `insight` |
| K17 | [止损编排](P06-detect-respond.md#k17) | 按剧本止损，先显示计划，再由有权限的人执行 | 响应 | `respond` |

采购还是自研，见 [P09 业界产品对照与选型](P09-market.md)第 5 节。

## 4. 从哪里开始

| 目标 | 先用 | 为什么 |
|---|---|---|
| 一小时内看到结果 | [K26](P05-posture.md#k26)、[K32](P05-posture.md#k32)、[K31](P05-posture.md#k31) | 只读检查，不需要部署服务 |
| 摸清公司在用哪些 AI | [K02](P01-governance-people.md#k02)、[K01](P01-governance-people.md#k01) | 从现有日志开始 |
| 放心安装 Skill 和 MCP | [K03](P03-supply-chain.md#k03)、[K04](P03-supply-chain.md#k04) | 安装是最常见的入口 |
| 上线一个能操作系统的 Agent | [K12](P04-runtime.md#k12)、[K07](P04-runtime.md#k07)、[K14](P04-runtime.md#k14)、[K15](P04-runtime.md#k15) | 身份、裁决和隔离缺一不可 |
| 管好模型密钥和费用 | [K06](P04-runtime.md#k06)、[K11](P04-runtime.md#k11) | 密钥离开应用，用量可以对账 |

按场景选择产品，见 [19 场景拆解与产品映射](../chapters/19-scenario-tooling.md)第 10 节的矩阵。按阶段建设，见同一章第 11 节。

## 5. 快速开始

需要 [uv](https://docs.astral.sh/uv/)。

```bash
cd tools && uv sync
uv run python examples/lifecycle.py --llm off   # 从需求到事件处置的完整演示
uv run adss deploy-check samples/deploy/bad     # 试一个检查
uv run adss runtime                             # 体检当前环境，不显示凭证的值
uv run pytest -q                                # 自动化测试，不联网
```

使用自己的 OpenAI 兼容端点：

```bash
export ADSS_LLM_BASE_URL=http://127.0.0.1:3425/v1
export ADSS_LLM_MODELS=模型1,模型2          # 前一个失败时使用下一个
```

> 💡 注意：`scan`、`audit` 和 `design-review` 默认调用大模型。被检查的内容会发送给模型服务，发送前先脱敏。没有批准的模型服务时，`scan` 使用 `--llm off`。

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
| [P07 核心产品详细设计](P07-core-design.md) | K03 扫描器、K07 策略网关和 K08 护栏的规则、裁决顺序和策略示例 |
| [P08 测试结果与生产化](P08-verification.md) | 自动化测试、真实模型测试、公共局限、从 MVP 到生产的顺序 |
| [P09 业界产品对照与选型](P09-market.md) | 市场格局、33 个组件的商业和开源产品、国内厂商、选型检查项 |
| [P10 产品自身的风险与落地难点](P10-risks-challenges.md) | 员工使用 AI 的全部方面、每个产品带来的风险和难点、行业痛点、引入前的 12 个问题 |
