# 01 全景与威胁模型

> 适用范围：本章适用于所有引入、开发或运营 AI 系统的企业部门。本章定义全书的使用场景、资产、攻击面和控制模型。
> 责任角色：CISO / 安全负责人（主责）；CIO、CTO、法务与合规、数据保护官（协同）
> 关联章节：[02 AI 安全治理](02-ai-governance.md)、[17 审计与成熟度](../delivery/17-audit-checklist-maturity.md)、[18 实施路线图](../delivery/18-implementation-roadmap.md)
> 交互工具：[分层治理地图](../../../interactive/governance-map.html)、[防御架构探索器](../../../interactive/defense-architecture.html)、[使用场景定级与控制选取](../../../interactive/scenario-scoping.html)

## 1. 概述

**第一次评审**：先看第 4、5 节。先按场景确定评审强度，再对每次调用判断来源与动作。治理贯穿准入、约束、观测和响应。第 2、3 节供架构复核时查漏。

例如，内部合同问答只读 L3 文档，按 S2 评审。检索时仍要检查提问者权限。以后增加发送功能，需要重新评审；原来的只读结论不能沿用。见[第 19 章](../delivery/19-scenario-tooling.md)第 1 节。

企业使用 AI 的方式有五种：员工直接使用 AI 助手、用 AI 辅助研发、构建 AI 应用、部署 Agent 自动执行任务、让 AI 参与业务决策。五种方式共用同一组底层要素：模型、数据、插件、身份和输出。

传统应用安全假设"代码决定行为"。AI 系统打破了这个假设：**模型的行为由输入决定，而输入可能来自攻击者**。所以 AI 安全的核心问题是：

1. 谁能影响模型的输入？
2. 模型的输出能触发什么动作？
3. 两者之间有没有一道独立于模型的检查？

这三个问题只覆盖一部分风险。本章 3.4 节把全部 78 类风险归到 8 个根本原因，并分开写出去掉原因的办法和只能减轻的办法。

> 🎯 打个比方：把 Agent 看作一位能力很强、但会照着任何纸条办事的新员工。他不会主动作恶，但他分不清哪张纸条来自老板，哪张来自路人。企业不能靠"培训他识别纸条"保证安全，而要规定他能进哪些房间、能签多大金额、哪些事必须找主管签字。
> 类比的局限：新员工能被追责、会积累经验；模型不会因为一次事故而记住教训，同样的攻击可以无限次重放。

## 2. 分层治理全景

AI 安全要治理十二层。**一次 AI 请求从上到下经过七层**：人员、业务、应用、Agent、模型、数据、运行环境。**五件事贯穿每一层**：治理与合规、身份与密钥、供应链、研发与交付、观测与响应。

![一次 AI 请求经过七层，五件事贯穿每一层](../../../generated/figures/layers.svg)

读图要点：

- 横着看一层：这一层会出什么事。例如第 4 层问"AI 能动手做什么"。
- 竖着看一根柱子：同一件事在每一层都要做。例如身份与密钥，员工有账号，Agent 有身份，数据库也有凭证。
- 用[分层治理地图](../../../interactive/governance-map.html)可以点开每一层，查看风险、控制、产品和对应的外部清单。
- 局限：一个风险常常跨几层。本方案把它放在最容易控制的一层，其他层只引用。

### 2.1 十二层一览

每一层的控制都应该覆盖准入、约束、观测和响应四个阶段。现在每一层都覆盖了四个阶段。没有产品的控制靠制度、流程、合同或其他系统落实。章节编号可以悬停查看标题。

| 层 | 要回答的问题 | 风险 | 控制 | MVP 支持 | 章节 |
|---|---|---|---|---|---|
| **1 人员** | 谁在用 AI，谁会被 AI 骗？ | 6 类 | 33 条 | 33 条中 19 条有产品，2 条完全做到 | [04](../scenarios/04-employee-ai-assistants.md)、[16](../security-domains/16-people-awareness.md) |
| **2 业务** | AI 的结论影响谁？ | 5 类 | 17 条 | 17 条中 14 条有产品，3 条完全做到 | [08](../scenarios/08-ai-business-decisions.md) |
| **3 应用** | 应用读了什么，又说出什么？ | 7 类 | 30 条 | 30 条中 21 条有产品，1 条完全做到 | [06](../scenarios/06-ai-applications-rag.md)、[12](../security-domains/12-ai-output-security.md) |
| **4 Agent** | AI 能动手做什么？ | 9 类 | 29 条 | 29 条中 25 条有产品，3 条完全做到 | [07](../scenarios/07-agent-automation.md)、[21](../lifecycle/21-cloud-deployment-external-ai.md) |
| **5 模型** | 模型从哪来，会不会变？ | 6 类 | 18 条 | 18 条中 14 条有产品，3 条完全做到 | [09](../security-domains/09-model-security.md) |
| **6 数据** | 什么数据进了 AI，能不能删掉？ | 7 类 | 21 条 | 21 条中 9 条有产品 | [10](../security-domains/10-data-security-privacy.md) |
| **7 运行环境** | AI 跑在哪里，能连到哪里？ | 4 类 | 20 条 | 20 条中 18 条有产品，5 条完全做到 | [21](../lifecycle/21-cloud-deployment-external-ai.md) |
| **8 治理与合规** | 谁负责，要守哪些规则？ | 7 类 | 21 条 | 21 条中 9 条有产品，4 条完全做到 | [02](02-ai-governance.md)、[03](03-standards-compliance.md) |
| **9 身份与密钥** | 以谁的名义，拿着什么钥匙？ | 7 类 | 26 条 | 26 条中 25 条有产品，1 条完全做到 | [13](../security-domains/13-identity-access-secrets.md) |
| **10 供应链** | 装了谁做的东西？ | 9 类 | 26 条 | 26 条中 22 条有产品 | [11](../security-domains/11-ai-supply-chain.md)、[21](../lifecycle/21-cloud-deployment-external-ai.md) |
| **11 研发与交付** | AI 怎样写代码、上线和下线？ | 7 类 | 42 条 | 42 条中 32 条有产品，1 条完全做到 | [05](../scenarios/05-ai-assisted-development.md)、[20](../lifecycle/20-product-lifecycle.md) |
| **12 观测与响应** | 能不能看见、停下和证明？ | 6 类 | 41 条 | 41 条中 29 条有产品，9 条完全做到 | [14](../security-domains/14-ai-assisted-security-audit.md)、[15](../security-domains/15-monitoring-detection-response.md) |
| **合计** | — | **80 类** | **324 条** | **324 条中 237 条有产品，32 条完全做到** | — |

### 2.2 每一层的风险和方案

每一层用同一种格式。"MVP 支持"写哪些产品落实这类风险的控制，以及做到多少。"公开清单"是第 2.3 节的 12 份清单中，有几份提到这类风险，悬停可以看到是哪几份。控制编号可以悬停查看要求，点击跳到定义。"参考"是公开的产品、项目和指南，括号中是值得参考的部分；列出不代表推荐。

**1 人员：谁在用 AI，谁会被 AI 骗？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 员工把机密交给外部 AI | 批准清单写明数据等级；公司账号登录；出口检查并脱敏；误输入 24 小时内处理 | 9 条中 6 条有产品：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06)、[内容护栏与违规意图识别](../../capabilities/runtime/P04-runtime.md#k08)、[敏感数据识别与 DLP](../../capabilities/runtime/P04-runtime.md#k10)、[研发 Agent 基线管理](../../capabilities/posture/P05-posture.md#k13)、[AI 账号与浏览器管控](../../capabilities/posture/P05-posture.md#k30) | <span class="tip" data-tip="OWASP 数据">1 份</span> | CLD-22、CLD-41、CLD-42、USE-01、USE-02、USE-06、USE-07、USE-09、USE-15 |
| 影子 AI | 阻断页直接给出批准的工具；每月比对上网日志和报销；2 个工作日内答复例外申请 | 5 条中 3 条有产品：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[影子 AI 发现](../../capabilities/governance/P01-governance-people.md#k02)、[AI 账号与浏览器管控](../../capabilities/posture/P05-posture.md#k30) | <span class="tip" data-tip="OWASP MCP、OWASP Skill、OWASP 数据、CoSAI、微软">5 份</span> | CLD-45、GOV-10、GOV-13、USE-08、USE-12 |
| 浏览器助手、会议机器人和连接器越界 | 用白名单管理；连接器单独审批；会议机器人先告知 | 4 条中 3 条有产品：[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12)、[AI 账号与浏览器管控](../../capabilities/posture/P05-posture.md#k30) | <span class="tip" data-tip="OWASP 数据、微软">2 份</span> | USE-04、USE-05、USE-11、USE-14 |
| 过度依赖 AI，缺少辨别能力 | 对外内容由本人复核；入职和每年培训；只从公司渠道安装工具 | 没有产品，靠制度和流程 | <span class="tip" data-tip="OWASP LLM、NIST AI 600-1、微软">3 份</span> | PPL-01、PPL-02、PPL-03、PPL-06、USE-10 |
| 深度伪造和 AI 钓鱼 | 高风险请求回拨核实；付款双人复核；每季度演练；30 分钟内冻结 | 7 条中 6 条有产品，2 条完全做到：[反钓鱼分析与上报](../../capabilities/governance/P01-governance-people.md#k21)、[高风险操作带外核验](../../capabilities/governance/P01-governance-people.md#k22) | <span class="tip" data-tip="NIST AI 600-1、微软、TC260 框架">3 份</span> | PPL-04、PPL-05、PPL-07、PPL-08、PPL-09、PPL-10、PPL-11 |
| 离职后仍能访问，监控侵犯隐私 | 离职当天停用；启用检查前告知员工并做影响评估 | 3 条中 1 条有产品：[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12) | — | USE-13、USE-16、USE-17 |

参考：微软 [Defender for Cloud Apps](https://learn.microsoft.com/en-us/defender-cloud-apps/set-up-cloud-discovery)（用上网日志发现影子 AI）；Google [Workspace 账号限制](https://support.google.com/a/answer/1668854)（只允许登录公司账号）；FBI [IC3 付款诈骗提醒](https://www.ic3.gov/PSA/2023/PSA230324)（回拨已知的号码核实）。

**2 业务：AI 的结论影响谁？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 编造和错误信息进入决策 | 只用经审批的知识源回答；附依据，置信度由模型之外的方法计算；承诺类输出由规则校验 | 6 条中 4 条有产品，1 条完全做到：[AI 决策记录与质检](../../capabilities/governance/P01-governance-people.md#k18)、[RAG 访问安全层](../../capabilities/runtime/P04-runtime.md#k09) | <span class="tip" data-tip="OWASP LLM、NIST AI 600-1、微软、TC260 框架、GB/T 45654">5 份</span> | BIZ-04、BIZ-05、BIZ-07、BIZ-08、OUT-13、PDL-03 |
| 偏见和歧视 | 上线前做偏差评估；受影响的人可以申诉 | 2 条中 1 条有产品：[AI 决策记录与质检](../../capabilities/governance/P01-governance-people.md#k18) | <span class="tip" data-tip="NIST AI 600-1、CSA MAESTRO、微软、TC260 框架、GB/T 45654">5 份</span> | BIZ-03、BIZ-14 |
| 人工复核流于形式 | 登记自主等级和决策责任人；先看证据，再看 AI 结论；不可逆的决定不能全自动 | 都有产品，1 条完全做到：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[AI 决策记录与质检](../../capabilities/governance/P01-governance-people.md#k18) | <span class="tip" data-tip="OWASP Agent、NIST AI 600-1、微软">3 份</span> | BIZ-01、BIZ-02、BIZ-06、BIZ-09 |
| 漂移和批量错误 | 监控漂移；每月抽样质检；15 分钟内切回人工；回溯并纠正 | 都有产品，1 条完全做到：[AI 决策记录与质检](../../capabilities/governance/P01-governance-people.md#k18) | <span class="tip" data-tip="CSA MAESTRO、微软、TC260 框架、TC260 智能体、GB/T 45654">5 份</span> | BIZ-10、BIZ-12、BIZ-13、BIZ-15 |
| 决定无法解释 | 保存每个决定的输入、版本和依据 | 都有产品：[AI 决策记录与质检](../../capabilities/governance/P01-governance-people.md#k18) | <span class="tip" data-tip="CSA MAESTRO、TC260 框架、TC260 智能体">3 份</span> | BIZ-11 |

参考：Evidently [evidently](https://github.com/evidentlyai/evidently)（漂移指标）；Fairlearn 社区 [fairlearn](https://github.com/fairlearn/fairlearn)（分组比较偏差）；AWS [Bedrock 自动推理检查](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-automated-reasoning-checks.html)（用规则核对回答）。

**3 应用：应用读了什么，又说出什么？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 提示注入 | 按作者给内容定信任等级；外部内容只当数据；价格、权限和动作由业务代码决定 | 10 条中 9 条有产品，1 条完全做到：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[红队与评估流水线](../../capabilities/supply-chain/P03-supply-chain.md#k05)、[内容护栏与违规意图识别](../../capabilities/runtime/P04-runtime.md#k08)、[RAG 访问安全层](../../capabilities/runtime/P04-runtime.md#k09)、[AI 遥测与 SIEM 检测](../../capabilities/detection-response/P06-detect-respond.md#k16) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、NIST AI 600-1、CoSAI、微软、TC260 框架、TC260 智能体">9 份</span> | APP-01、APP-02、APP-04、APP-06、APP-07、APP-08、APP-09、APP-15、APP-16、APP-19 |
| 输出有害内容，服务被用来作恶 | 对外输出做内容安全检查 | 都有产品：[内容护栏与违规意图识别](../../capabilities/runtime/P04-runtime.md#k08) | <span class="tip" data-tip="NIST AI 600-1、CSA MAESTRO、微软、TC260 框架、TC260 智能体、GB/T 45654">6 份</span> | OUT-10 |
| 越权检索和跨租户串漏 | 用提问者本人的权限检索和调用工具；按租户隔离全部数据面 | 都有产品：[红队与评估流水线](../../capabilities/supply-chain/P03-supply-chain.md#k05)、[RAG 访问安全层](../../capabilities/runtime/P04-runtime.md#k09) | <span class="tip" data-tip="OWASP LLM、OWASP MCP、OWASP 数据、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">8 份</span> | APP-05、APP-13 |
| 系统提示泄露或被篡改 | 提示中不放密钥和权限逻辑；模板进版本控制 | 没有产品，靠制度和流程 | <span class="tip" data-tip="OWASP LLM、微软">2 份</span> | APP-03、APP-11 |
| 输出被当作代码执行 | 登记输出去向；用固定结构；禁止拼接进 SQL 和命令 | 5 条中 1 条有产品：[AI 决策记录与质检](../../capabilities/governance/P01-governance-people.md#k18)、[原型与生成应用检查](../../capabilities/development/P02-development.md#k25) | <span class="tip" data-tip="OWASP LLM、OWASP 数据、CoSAI">3 份</span> | OUT-01、OUT-02、OUT-03、OUT-04、OUT-06 |
| 数据随输出外泄 | 只加载允许的图片和链接；返回前检测敏感数据；泄露后撤回 | 7 条中 6 条有产品：[红队与评估流水线](../../capabilities/supply-chain/P03-supply-chain.md#k05)、[内容护栏与违规意图识别](../../capabilities/runtime/P04-runtime.md#k08)、[AI 遥测与 SIEM 检测](../../capabilities/detection-response/P06-detect-respond.md#k16) | <span class="tip" data-tip="OWASP LLM、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、TC260 框架、TC260 智能体">7 份</span> | APP-10、OUT-05、OUT-09、OUT-14、OUT-15、OUT-16、OUT-17 |
| 费用滥用和服务中断 | 限制速率、长度和费用；能快速回滚和降级 | 3 条中 2 条有产品：[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06) | <span class="tip" data-tip="OWASP LLM、OWASP 数据、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">7 份</span> | APP-12、APP-18、OUT-12 |

参考：Google [Model Armor](https://docs.cloud.google.com/model-armor/overview)（提示和回答分别检查）；NVIDIA [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails)（输入和输出护栏）；微软 [Prompt Shields](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection)（标出外部内容的边界）；微软 [Azure AI Search 文档级权限](https://learn.microsoft.com/en-us/azure/search/search-document-level-access-overview)（检索时按用户权限过滤）。

**4 Agent：AI 能动手做什么？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 注入变成动作 | 所有工具调用经过策略网关；按信任 × 风险矩阵决定；会话带污点标记 | 都有产品，1 条完全做到：[红队与评估流水线](../../capabilities/supply-chain/P03-supply-chain.md#k05)、[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">10 份</span> | AGT-07、AGT-08、AGT-09 |
| 越权和不可逆操作 | 工具白名单并定级；先模拟后执行；执行前备份；一键停止 | 7 条中 5 条有产品，1 条完全做到：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[红队与评估流水线](../../capabilities/supply-chain/P03-supply-chain.md#k05)、[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07)、[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12)、[出站控制与终端检测](../../capabilities/runtime/P04-runtime.md#k15)、[AI 工作流编排审计](../../capabilities/posture/P05-posture.md#k27) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP 数据、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">8 份</span> | AGT-01、AGT-02、AGT-03、AGT-06、AGT-15、AGT-16、AGT-23 |
| 审批疲劳 | 审批界面写全信息；禁止批量批准不可逆操作；减少不必要的确认 | 都有产品：[高风险操作带外核验](../../capabilities/governance/P01-governance-people.md#k22)、[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07) | <span class="tip" data-tip="OWASP Agent、NIST AI 600-1、微软">3 份</span> | AGT-12、AGT-13、AGT-14 |
| 工具描述投毒和 MCP 缺陷 | 只装审查过的 MCP；远程要认证，本地要隔离；检查描述中的指令 | 都有产品：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[AI 组件准入扫描器](../../capabilities/supply-chain/P03-supply-chain.md#k03)、[内部制品仓库与 MCP 注册中心](../../capabilities/supply-chain/P03-supply-chain.md#k04)、[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07) | <span class="tip" data-tip="OWASP Agent、OWASP MCP、OWASP Skill、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">8 份</span> | AGT-04、AGT-05、AGT-18、SCM-13 |
| 多 Agent 之间错误传递 | 其他 Agent 的消息按外部内容处理 | 都有产品：[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12) | <span class="tip" data-tip="OWASP Agent、OWASP 数据、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">7 份</span> | AGT-17 |
| 记忆和上下文被污染 | 控制谁能写入长期记忆；能按来源下线内容 | 都有产品，1 条完全做到：[RAG 访问安全层](../../capabilities/runtime/P04-runtime.md#k09)、[Agent 事件止损编排](../../capabilities/detection-response/P06-detect-respond.md#k17) | <span class="tip" data-tip="OWASP Agent、CoSAI、微软、TC260 框架、TC260 智能体">5 份</span> | APP-14、APP-17 |
| 失控循环和异常行为 | 设预算和影响上限；检测异常；定期复核工具和等级 | 4 条中 2 条有产品：[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07)、[AI 遥测与 SIEM 检测](../../capabilities/detection-response/P06-detect-respond.md#k16) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">7 份</span> | AGT-11、AGT-21、AGT-22、AGT-25 |
| 行为无法追查 | 每次工具调用都写审计日志 | 都有产品：[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07) | <span class="tip" data-tip="OWASP MCP、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">6 份</span> | AGT-20 |
| 编排平台的漏洞和错误流程 | 流程导出后评审；不可信输入之后的高风险节点按信任 × 风险矩阵处理；平台放内网 | 都有产品：[AI 工作流编排审计](../../capabilities/posture/P05-posture.md#k27) | <span class="tip" data-tip="CSA MAESTRO、TC260 框架、TC260 智能体">3 份</span> | CLD-31、CLD-32、CLD-33、CLD-34 |

参考：Google [CaMeL（研究代码）](https://github.com/google-research/camel-prompt-injection)（控制流和不可信数据分开）；慢雾科技 [MCP 安全检查清单](https://github.com/slowmist/MCP-Security-Checklist)（服务端、客户端和多 MCP 的检查项）；慢雾科技 [OpenClaw 安全实践指南](https://github.com/slowmist/openclaw-security-practice-guide)（事前、事中、事后三道防线）；Cloudflare [MCP 服务门户](https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/)（一个入口，逐个开关工具并记录）；CNCF [Open Policy Agent](https://github.com/open-policy-agent/opa)（决策和执行分开）。

**5 模型：模型从哪来，会不会变？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 越狱和对抗输入 | 不把模型的拒答当作安全边界，后果由模型之外的控制限制；每个版本先做安全评估，高风险场景做红队测试 | 都有产品：[红队与评估流水线](../../capabilities/supply-chain/P03-supply-chain.md#k05) | <span class="tip" data-tip="CoSAI、CSA MAESTRO、TC260 框架、TC260 智能体">4 份</span> | MDL-05、MDL-06、MDL-16 |
| 恶意模型文件和数据集 | 加载前校验来源并扫描；优先用不可执行的格式，不运行附带的代码 | 都有产品：[AI 组件准入扫描器](../../capabilities/supply-chain/P03-supply-chain.md#k03) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">11 份</span> | MDL-04、SCM-07 |
| 微调投毒、后门和安全退化 | 审查训练数据来源，保留数据集哈希；微调后的模型重新做安全评估 | 都有产品：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01) | <span class="tip" data-tip="OWASP LLM、OWASP 数据、CoSAI、CSA MAESTRO、TC260 框架">5 份</span> | MDL-07 |
| 模型被窃取 | 权重按机密保护；限制对外接口的速率和输出字段；退役时删除 | 3 条中 1 条有产品，1 条完全做到：[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06) | <span class="tip" data-tip="OWASP 数据、CoSAI、CSA MAESTRO">3 份</span> | MDL-10、MDL-11、MDL-19 |
| 静默更新和单一依赖 | 固定版本；变更前回归；准备备用模型和回滚 | 5 条中 4 条有产品：[红队与评估流水线](../../capabilities/supply-chain/P03-supply-chain.md#k05)、[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06)、[AI 网关配置审计](../../capabilities/posture/P05-posture.md#k29)、[Agent 事件止损编排](../../capabilities/detection-response/P06-detect-respond.md#k17) | <span class="tip" data-tip="OWASP Skill、NIST AI 600-1、CSA MAESTRO、微软、TC260 框架、TC260 智能体">6 份</span> | MDL-12、MDL-13、MDL-14、MDL-17、MDL-18 |
| 提供方条款不满足要求 | 登记模型；做尽职调查；按结论限定数据等级 | 4 条中 3 条有产品，2 条完全做到：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06) | <span class="tip" data-tip="NIST AI 600-1、TC260 框架">2 份</span> | MDL-01、MDL-02、MDL-03、MDL-15 |

参考：NVIDIA [garak](https://github.com/NVIDIA/garak)（用探针批量测试模型）；微软 [PyRIT](https://github.com/microsoft/PyRIT)（多轮红队测试）；Protect AI [modelscan](https://github.com/protectai/modelscan)（加载前扫描模型文件）；Sigstore [model-transparency](https://github.com/sigstore/model-transparency)（给模型签名）。

**6 数据：什么数据进了 AI，能不能删掉？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 高等级数据进入低控制的模型 | 按数据等级 × 部署类型矩阵放行；先最小化和脱敏；合同写明不训练 | 3 条中 2 条有产品：[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06)、[敏感数据识别与 DLP](../../capabilities/runtime/P04-runtime.md#k10) | <span class="tip" data-tip="NIST AI 600-1、CoSAI、TC260 框架、TC260 智能体、GB/T 45654">5 份</span> | DAT-01、DAT-04、DAT-06 |
| 数据和知识库投毒，质量不足 | 登记来源和许可；入库前审查；更新后跑回归 | 4 条中 2 条有产品：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[RAG 访问安全层](../../capabilities/runtime/P04-runtime.md#k09) | <span class="tip" data-tip="OWASP LLM、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、GB/T 45654">8 份</span> | DAT-02、DAT-03、DAT-12、SCM-09 |
| 数据集共享错误 | 用最小范围、只读、短期的令牌；记录血缘；泄露后隔离并通知 | 3 条中 2 条有产品：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[RAG 访问安全层](../../capabilities/runtime/P04-runtime.md#k09)、[Agent 事件止损编排](../../capabilities/detection-response/P06-detect-respond.md#k17) | <span class="tip" data-tip="OWASP LLM、OWASP 数据、CSA MAESTRO、微软、TC260 框架、TC260 智能体">6 份</span> | DAT-10、DAT-11、DAT-15 |
| 训练数据被复述 | 训练前去重并剔除个人信息；定期做提取测试 | 没有产品，靠制度和流程 | <span class="tip" data-tip="OWASP LLM、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、TC260 框架、TC260 智能体">7 份</span> | DAT-09、DAT-13、DAT-16 |
| 留存过久，删除不彻底 | 每类副本都有保留期；删除请求覆盖全部副本 | 没有产品，靠制度和流程 | <span class="tip" data-tip="OWASP 数据、CoSAI、微软、TC260 框架、TC260 智能体">5 份</span> | DAT-14 |
| 日志成为新的敏感数据 | 写入前脱敏；限制访问；设保留期 | 没有产品，靠制度和流程 | <span class="tip" data-tip="OWASP 数据、CSA MAESTRO">2 份</span> | DET-06、DET-07、DET-08 |
| 源代码外泄 | 仓库分级；用抓包验证数据流；放诱饵凭证 | 4 条中 3 条有产品：[外部 Agent 准入评估](../../capabilities/supply-chain/P03-supply-chain.md#k28)、[敏感数据识别与 DLP](../../capabilities/runtime/P04-runtime.md#k10)、[一次性执行沙箱](../../capabilities/runtime/P04-runtime.md#k14)、[入侵诱饵与诱饵凭证](../../capabilities/detection-response/P06-detect-respond.md#k34) | <span class="tip" data-tip="OWASP 数据">1 份</span> | CLD-18、CLD-19、CLD-20、CLD-21 |

参考：微软 [Purview 文档指纹](https://learn.microsoft.com/en-us/purview/document-fingerprinting)（用指纹识别机密文件）；Grab [大模型数据分级](https://engineering.grab.com/llm-powered-data-classification)（按列定级，由负责人确认）；Cloudflare [AI Gateway DLP](https://developers.cloudflare.com/ai-gateway/features/dlp/)（在网关检查提示和回答）；Databricks [DASF](https://www.databricks.com/resources/whitepaper/databricks-ai-security-framework-dasf)（按组件列出数据风险）。

**7 运行环境：AI 跑在哪里，能连到哪里？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 服务暴露在公网，组件有漏洞 | 绑定内网并启用鉴权；最小权限运行；锁定版本并限期打补丁 | 都有产品，1 条完全做到：[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06)、[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12)、[AI 账号与浏览器管控](../../capabilities/posture/P05-posture.md#k30)、[Agent 运行环境体检](../../capabilities/posture/P05-posture.md#k31)、[AI 部署与行为基线检查](../../capabilities/posture/P05-posture.md#k26) | <span class="tip" data-tip="OWASP Agent、OWASP MCP、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">7 份</span> | CLD-09、CLD-11、CLD-13、CLD-44、MDL-09 |
| 沙箱逃逸和非预期代码执行 | 一次性隔离环境；用前体检；沙箱不可用就停止 | 都有产品，2 条完全做到：[外部 Agent 准入评估](../../capabilities/supply-chain/P03-supply-chain.md#k28)、[一次性执行沙箱](../../capabilities/runtime/P04-runtime.md#k14)、[Agent 运行环境体检](../../capabilities/posture/P05-posture.md#k31) | <span class="tip" data-tip="OWASP Agent、OWASP MCP、OWASP Skill、CoSAI、微软、TC260 智能体">6 份</span> | CLD-14、CLD-15、CLD-16、CLD-17、DEV-07 |
| 外联和横向移动 | 出站默认拒绝；声明行为基线并比对；会话中不放长期凭证 | 5 条中 4 条有产品：[密钥管理与密钥扫描](../../capabilities/runtime/P04-runtime.md#k11)、[出站控制与终端检测](../../capabilities/runtime/P04-runtime.md#k15)、[Agent 运行环境体检](../../capabilities/posture/P05-posture.md#k31)、[云端研发环境检查](../../capabilities/posture/P05-posture.md#k32)、[AI 部署与行为基线检查](../../capabilities/posture/P05-posture.md#k26) | <span class="tip" data-tip="CSA MAESTRO、TC260 智能体">2 份</span> | CLD-02、CLD-05、CLD-07、CLD-10、CLD-12 |
| AI 网关成为单点 | 按关键系统管理；密钥放密钥库；演练故障 | 5 条中 4 条有产品，2 条完全做到：[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06)、[密钥管理与密钥扫描](../../capabilities/runtime/P04-runtime.md#k11)、[AI 部署与行为基线检查](../../capabilities/posture/P05-posture.md#k26)、[AI 网关配置审计](../../capabilities/posture/P05-posture.md#k29) | <span class="tip" data-tip="OWASP LLM、OWASP 数据、CoSAI、CSA MAESTRO、TC260 框架">5 份</span> | CLD-35、CLD-36、CLD-37、CLD-39、CLD-46 |

参考：Google [gVisor](https://github.com/google/gvisor)（用独立的内核层隔离）；AWS [Firecracker](https://github.com/firecracker-microvm/firecracker)（微型虚拟机）；Anthropic [sandbox-runtime](https://github.com/anthropics/sandbox-runtime)（同时限制文件和网络）；NVIDIA [AI 红队沙箱指南](https://developer.nvidia.com/blog/practical-security-guidance-for-sandboxing-agentic-workflows-and-managing-execution-risk)（必须有的沙箱限制）。

**8 治理与合规：谁负责，要守哪些规则？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 资产不清，没有责任人 | 登记全部 AI 资产，每项写明业务和技术责任人 | 完全做到：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01) | <span class="tip" data-tip="OWASP MCP、OWASP Skill、OWASP 数据、CoSAI、微软">5 份</span> | GOV-01、GOV-02 |
| 定级缺失或过时 | 上线前定级；变更后 10 个工作日内重新定级；定期复审 | 都有产品，1 条完全做到：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[需求与设计安全评审](../../capabilities/development/P02-development.md#k24)、[AI 遥测与 SIEM 检测](../../capabilities/detection-response/P06-detect-respond.md#k16) | <span class="tip" data-tip="OWASP Skill、微软">2 份</span> | GOV-03、GOV-11、GOV-12 |
| 制度只在纸上 | 委员会和书面审批权限；例外和风险接受都有到期日；每年做差距评估 | 6 条中 3 条有产品，1 条完全做到：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01) | <span class="tip" data-tip="OWASP Skill、微软">2 份</span> | CMP-09、GOV-05、GOV-06、GOV-07、GOV-08、GOV-09 |
| 法规义务遗漏 | 维护法规清单；把义务对应到控制和责任人；确认备案；跟踪修订 | 没有产品，靠制度和流程 | <span class="tip" data-tip="OWASP 数据、NIST AI 600-1、CSA MAESTRO、TC260 框架、GB/T 45654">5 份</span> | CMP-01、CMP-02、CMP-04、CMP-07、CMP-11 |
| 生成内容没有标识 | 按标识办法和国家标准加显式和隐式标识 | 都有产品：[AI 内容标识](../../capabilities/governance/P01-governance-people.md#k19) | <span class="tip" data-tip="OWASP 数据、NIST AI 600-1、CSA MAESTRO、TC260 框架、GB/T 45654">5 份</span> | CMP-05 |
| 个人信息未评估，违规出境 | 上线前做影响评估；传输前判定出境路径 | 没有产品，靠制度和流程 | <span class="tip" data-tip="NIST AI 600-1、CoSAI、TC260 框架、TC260 智能体、GB/T 45654">5 份</span> | CMP-03、CMP-06 |
| 记录和报告不足 | 按期限保存记录；写明报告时限、对象和批准人 | 没有产品，靠制度和流程 | <span class="tip" data-tip="OWASP MCP、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体、GB/T 45654">9 份</span> | CMP-08、CMP-10 |

参考：云安全联盟 [AI 控制矩阵](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix)（控制和标准的映射）；VerifyWise [verifywise](https://github.com/verifywise-ai/verifywise)（登记、评审和变更记录）；网安标委 [人工智能安全治理框架 3.0](https://www.cac.gov.cn/2026-09/14/c_1791137092283345.htm)（风险分类）。

**9 身份与密钥：以谁的名义，拿着什么钥匙？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 权限过大的长期凭证 | 短期凭证；逐项审查授权范围；高风险权限临时申请 | 5 条中 4 条有产品：[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12)、[出站控制与终端检测](../../capabilities/runtime/P04-runtime.md#k15) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、CSA MAESTRO、微软、TC260 框架、TC260 智能体">8 份</span> | AGT-10、IAM-02、IAM-03、IAM-05、IAM-07 |
| 混淆代理和令牌透传 | 每个令牌只能用于一个下游资源 | 都有产品：[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07)、[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12)、[出站控制与终端检测](../../capabilities/runtime/P04-runtime.md#k15) | <span class="tip" data-tip="OWASP Agent、CoSAI、微软">3 份</span> | IAM-06 |
| 共享身份，操作人不明 | 每个 Agent 有独立身份；委托链中保留发起人 | 都有产品：[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06)、[密钥管理与密钥扫描](../../capabilities/runtime/P04-runtime.md#k11)、[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12)、[出站控制与终端检测](../../capabilities/runtime/P04-runtime.md#k15) | <span class="tip" data-tip="OWASP Agent、OWASP MCP、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">7 份</span> | IAM-01、IAM-04、IAM-12、IAM-23 |
| 密钥进入模型、日志或客户端 | 密钥不进上下文；扫描全部载体；不发给客户端 | 都有产品：[原型与生成应用检查](../../capabilities/development/P02-development.md#k25)、[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06)、[RAG 访问安全层](../../capabilities/runtime/P04-runtime.md#k09)、[密钥管理与密钥扫描](../../capabilities/runtime/P04-runtime.md#k11)、[出站控制与终端检测](../../capabilities/runtime/P04-runtime.md#k15)、[Agent 运行环境体检](../../capabilities/posture/P05-posture.md#k31)、[AI 部署与行为基线检查](../../capabilities/posture/P05-posture.md#k26) | <span class="tip" data-tip="OWASP MCP、OWASP 数据、CoSAI、TC260 框架、TC260 智能体">5 份</span> | DAT-07、IAM-09、IAM-11、IAM-16、IAM-17、IAM-18、IAM-20 |
| 密钥被盗用 | 在提供商处限制用途和消费；用量与网关日志对账；突增告警 | 都有产品，1 条完全做到：[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06)、[密钥管理与密钥扫描](../../capabilities/runtime/P04-runtime.md#k11)、[AI 遥测与 SIEM 检测](../../capabilities/detection-response/P06-detect-respond.md#k16) | <span class="tip" data-tip="OWASP LLM、OWASP MCP、OWASP 数据、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">8 份</span> | DET-12、IAM-19、IAM-22 |
| Agent 自己批准自己 | 执行和审批分开 | 都有产品：[高风险操作带外核验](../../capabilities/governance/P01-governance-people.md#k22)、[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07)、[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、CSA MAESTRO、微软、TC260 框架、TC260 智能体">8 份</span> | IAM-08 |
| 停用后没有回收 | 每季度复核；一次吊销全部凭证；泄露时先吊销后调查 | 都有产品：[密钥管理与密钥扫描](../../capabilities/runtime/P04-runtime.md#k11)、[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12)、[Agent 事件止损编排](../../capabilities/detection-response/P06-detect-respond.md#k17) | <span class="tip" data-tip="CoSAI、TC260 智能体">2 份</span> | IAM-10、IAM-13、IAM-14、IAM-15、IAM-21 |

参考：微软 [Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/what-is-microsoft-entra-agent-id)（Agent 有自己的身份）；CNCF [SPIRE](https://github.com/spiffe/spire)（给工作负载发短期身份）；HashiCorp [Vault](https://github.com/hashicorp/vault)（凭证有租期，可以吊销）；Truffle Security [TruffleHog](https://github.com/trufflesecurity/trufflehog)（找到密钥后确认是否有效）。

**10 供应链：装了谁做的东西？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 供应商未经评估 | 维护批准清单；用安全问卷评估 | 都有产品：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[外部 Agent 准入评估](../../capabilities/supply-chain/P03-supply-chain.md#k28) | <span class="tip" data-tip="NIST AI 600-1、TC260 框架">2 份</span> | GOV-04、USE-03 |
| 恶意 Skill、插件和 MCP | 首次安装前人工审查并动态测试；只从内部仓库安装；最小权限运行 | 6 条中 4 条有产品：[AI 组件准入扫描器](../../capabilities/supply-chain/P03-supply-chain.md#k03)、[内部制品仓库与 MCP 注册中心](../../capabilities/supply-chain/P03-supply-chain.md#k04)、[一次性执行沙箱](../../capabilities/runtime/P04-runtime.md#k14)、[出站控制与终端检测](../../capabilities/runtime/P04-runtime.md#k15)、[研发 Agent 基线管理](../../capabilities/posture/P05-posture.md#k13) | <span class="tip" data-tip="OWASP Agent、OWASP MCP、OWASP Skill、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">8 份</span> | SCM-02、SCM-03、SCM-04、SCM-05、SCM-11、SCM-16 |
| 更新后变成恶意 | 锁定版本并签名；更新等于重新准入；持续复扫 | 都有产品：[AI 组件准入扫描器](../../capabilities/supply-chain/P03-supply-chain.md#k03)、[内部制品仓库与 MCP 注册中心](../../capabilities/supply-chain/P03-supply-chain.md#k04)、[AI 部署与行为基线检查](../../capabilities/posture/P05-posture.md#k26) | <span class="tip" data-tip="OWASP Skill、CSA MAESTRO、微软、TC260 智能体">4 份</span> | SCM-06、SCM-12、SCM-15 |
| 依赖包被劫持 | 默认禁用安装脚本；订阅恶意包情报 | 2 条中 1 条有产品：[研发 Agent 基线管理](../../capabilities/posture/P05-posture.md#k13) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">11 份</span> | SCM-14、SCM-19 |
| 安装 AI 编造的包 | 确认包真实存在并过冷静期；只从企业镜像安装 | 都有产品：[AI 变更安全闸门](../../capabilities/development/P02-development.md#k23)、[AI 组件准入扫描器](../../capabilities/supply-chain/P03-supply-chain.md#k03)、[研发 Agent 基线管理](../../capabilities/posture/P05-posture.md#k13) | <span class="tip" data-tip="OWASP LLM">1 份</span> | OUT-08、SCM-10 |
| 出事时找不到受影响的系统 | 维护 AI 物料清单；确认恶意后下架并推送撤销 | 4 条中 3 条有产品：[影子 AI 发现](../../capabilities/governance/P01-governance-people.md#k02)、[内部制品仓库与 MCP 注册中心](../../capabilities/supply-chain/P03-supply-chain.md#k04)、[Agent 事件止损编排](../../capabilities/detection-response/P06-detect-respond.md#k17) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">11 份</span> | PDL-18、SCM-01、SCM-17、SCM-18 |
| 外部 Agent 和中转接口不可信 | 准入评估；沙箱试运行并比对声明；禁止未授权中转 | 都有产品：[外部 Agent 准入评估](../../capabilities/supply-chain/P03-supply-chain.md#k28)、[模型调用网关](../../capabilities/runtime/P04-runtime.md#k06)、[一次性执行沙箱](../../capabilities/runtime/P04-runtime.md#k14)、[研发 Agent 基线管理](../../capabilities/posture/P05-posture.md#k13)、[Agent 运行环境体检](../../capabilities/posture/P05-posture.md#k31)、[云端研发环境检查](../../capabilities/posture/P05-posture.md#k32)、[AI 网关配置审计](../../capabilities/posture/P05-posture.md#k29) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">11 份</span> | CLD-23、CLD-24、CLD-25、CLD-26、CLD-38 |
| 内部市场的组件谁都能装，没人负责 | 按权限和数据等级限定谁能安装；登记负责人和复审日期；先发一个团队 | 都有产品：[内部制品仓库与 MCP 注册中心](../../capabilities/supply-chain/P03-supply-chain.md#k04) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">11 份</span> | SCM-21 |
| 组件把内部信息带出去 | 上架前扫描密钥、内网地址和个人信息；对外发布要审批 | 都有产品：[内部制品仓库与 MCP 注册中心](../../capabilities/supply-chain/P03-supply-chain.md#k04) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">11 份</span> | SCM-22 |

参考：慢雾科技 [Agent 安全审查 Skill](https://github.com/slowmist/slowmist-agent-security)（安装前审查来源、文件和代码）；腾讯朱雀实验室 [AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard)（扫描 MCP、Skill 和 AI 组件）；思科 [skill-scanner](https://github.com/cisco-ai-defense/skill-scanner)（规则、数据流和模型一起判断）；Snyk [agent-scan](https://github.com/snyk/agent-scan)（盘点本机的 Agent 组件）。

**11 研发与交付：AI 怎样写代码、上线和下线？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 需求、设计和原型没有安全要求 | 需求写明滥用场景和兜底；设计做威胁建模；原型不连生产数据 | 都有产品，1 条完全做到：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[需求与设计安全评审](../../capabilities/development/P02-development.md#k24)、[原型与生成应用检查](../../capabilities/development/P02-development.md#k25)、[敏感数据识别与 DLP](../../capabilities/runtime/P04-runtime.md#k10) | <span class="tip" data-tip="TC260 智能体">1 份</span> | PDL-01、PDL-02、PDL-04、PDL-05、PDL-06、PDL-07、PDL-15 |
| 仓库和设计稿中的注入 | 外部仓库用受限模式打开；禁止自动运行；扫描隐藏字符 | 5 条中 4 条有产品：[AI 变更安全闸门](../../capabilities/development/P02-development.md#k23)、[AI 组件准入扫描器](../../capabilities/supply-chain/P03-supply-chain.md#k03)、[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07)、[云端研发环境检查](../../capabilities/posture/P05-posture.md#k32) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、NIST AI 600-1、CoSAI、微软、TC260 框架、TC260 智能体">9 份</span> | CLD-06、DEV-03、DEV-04、DEV-05、PDL-08 |
| 研发 Agent 权限过大 | 统一下发并锁定配置；禁止读密钥和连生产；出站只开白名单 | 9 条中 8 条有产品：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[密钥管理与密钥扫描](../../capabilities/runtime/P04-runtime.md#k11)、[出站控制与终端检测](../../capabilities/runtime/P04-runtime.md#k15)、[研发 Agent 基线管理](../../capabilities/posture/P05-posture.md#k13)、[云端研发环境检查](../../capabilities/posture/P05-posture.md#k32) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、CSA MAESTRO、微软、TC260 框架、TC260 智能体">8 份</span> | DEV-01、DEV-02、DEV-06、DEV-08、DEV-09、DEV-10、DEV-11、DEV-12、DEV-16 |
| 流水线中的 Agent 被利用 | 处理外部输入的 Agent 不接触密钥；发布权限分开 | 6 条中 5 条有产品：[AI 变更安全闸门](../../capabilities/development/P02-development.md#k23)、[AI 代码审计工作台](../../capabilities/development/P02-development.md#k20)、[云端研发环境检查](../../capabilities/posture/P05-posture.md#k32) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、CSA MAESTRO、微软、TC260 框架、TC260 智能体">8 份</span> | CLD-04、DEV-13、PDL-13、PDL-14、PDL-17、PDL-19 |
| 生成代码有漏洞，测试被弱化 | 规范写进 AI 的上下文；每个合并请求人工评审并扫描；发起人不能批准自己；弱化测试单独审批 | 都有产品：[AI 变更安全闸门](../../capabilities/development/P02-development.md#k23)、[AI 代码审计工作台](../../capabilities/development/P02-development.md#k20)、[红队与评估流水线](../../capabilities/supply-chain/P03-supply-chain.md#k05)、[密钥管理与密钥扫描](../../capabilities/runtime/P04-runtime.md#k11) | <span class="tip" data-tip="OWASP LLM">1 份</span> | DEV-14、OUT-07、PDL-09、PDL-10、PDL-11、PDL-16 |
| 研发工具自身被投毒 | 扩展用白名单；24 小时内全员排查和卸载 | 5 条中 1 条有产品：[内部制品仓库与 MCP 注册中心](../../capabilities/supply-chain/P03-supply-chain.md#k04) | <span class="tip" data-tip="OWASP LLM、OWASP Agent、OWASP MCP、OWASP Skill、OWASP 数据、NIST AI 600-1、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">11 份</span> | CLD-08、DEV-17、DEV-19、DEV-20、DEV-21 |
| 运维误操作，下线不彻底 | 运维 Agent 默认只读；备份用另一套权限；按清单下线 | 4 条中 1 条有产品：[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07) | <span class="tip" data-tip="OWASP Skill、CoSAI、CSA MAESTRO、微软、TC260 智能体">5 份</span> | PDL-20、PDL-21、PDL-22、PDL-23 |

参考：Cloudflare [security-audit-skill](https://github.com/cloudflare/security-audit-skill)（覆盖账本和独立反驳）；Google [CodeMender](https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/)（先证明漏洞，再检查修复）；Trail of Bits [skills](https://github.com/trailofbits/skills)（审计、误报检查和补丁验证的 Skill）；GitHub [Copilot Agent 的限制](https://docs.github.com/en/copilot/concepts/agents/coding-agent/risks-and-mitigations)（Agent 不能批准和合并）；AWS [Threat Composer](https://github.com/awslabs/threat-composer)（结构化的威胁建模）。

**12 观测与响应：能不能看见、停下和证明？**

| 风险 | 怎样治理 | MVP 支持 | 公开清单 | 控制 |
|---|---|---|---|---|
| 没有日志，或者无法关联 | 统一字段和会话标识；防篡改 | 4 条中 3 条有产品：[AI 遥测与 SIEM 检测](../../capabilities/detection-response/P06-detect-respond.md#k16) | <span class="tip" data-tip="OWASP MCP、CoSAI、CSA MAESTRO、微软、TC260 框架、TC260 智能体">6 份</span> | DET-01、DET-04、DET-05、DET-09 |
| 攻击没有被发现 | 部署必选检测用例；监控日志是否中断；持续做对抗测试；用隔离的诱饵发现入侵 | 7 条中 5 条有产品：[红队与评估流水线](../../capabilities/supply-chain/P03-supply-chain.md#k05)、[AI 遥测与 SIEM 检测](../../capabilities/detection-response/P06-detect-respond.md#k16)、[入侵诱饵与诱饵凭证](../../capabilities/detection-response/P06-detect-respond.md#k34) | <span class="tip" data-tip="OWASP Skill、OWASP 数据、CoSAI、CSA MAESTRO、TC260 智能体">5 份</span> | DET-03、DET-10、DET-11、DET-13、DET-14、DET-19、DET-20 |
| 出事时停不下来 | 上线前确认止损手段；先止损再调查；复盘写回规则 | 5 条中 4 条有产品：[AI 资产与准入平台](../../capabilities/governance/P01-governance-people.md#k01)、[AI 遥测与 SIEM 检测](../../capabilities/detection-response/P06-detect-respond.md#k16)、[Agent 事件止损编排](../../capabilities/detection-response/P06-detect-respond.md#k17) | <span class="tip" data-tip="TC260 框架">1 份</span> | DET-02、DET-15、DET-16、DET-17、DET-18 |
| AI 审计误报、漏报和误关闭告警 | 高危发现要有证据；人签字；写明没有检查的部分；由代码决定能否关闭告警 | 12 条中 9 条有产品，7 条完全做到：[AI 代码审计工作台](../../capabilities/development/P02-development.md#k20)、[AI 遥测与 SIEM 检测](../../capabilities/detection-response/P06-detect-respond.md#k16) | <span class="tip" data-tip="OWASP Skill、CoSAI、CSA MAESTRO、TC260 智能体">4 份</span> | AUD-03、AUD-04、AUD-06、AUD-07、AUD-09、AUD-10、AUD-12、AUD-13、AUD-15、AUD-16、AUD-17、AUD-25 |
| 安全 AI 自身泄密或被注入 | 只用批准的模型读源码；被审计材料只当数据 | 5 条中 3 条有产品，1 条完全做到：[AI 代码审计工作台](../../capabilities/development/P02-development.md#k20)、[敏感数据识别与 DLP](../../capabilities/runtime/P04-runtime.md#k10) | <span class="tip" data-tip="OWASP 数据、CSA MAESTRO">2 份</span> | AUD-01、AUD-02、AUD-05、AUD-11、AUD-14 |
| 渗透测试 Agent 越界 | 书面授权；在 Agent 之外限制范围和速率；1 分钟内停止 | 8 条中 5 条有产品，1 条完全做到：[Agent 工具策略网关](../../capabilities/runtime/P04-runtime.md#k07)、[非人类身份与短期凭证](../../capabilities/runtime/P04-runtime.md#k12)、[一次性执行沙箱](../../capabilities/runtime/P04-runtime.md#k14)、[出站控制与终端检测](../../capabilities/runtime/P04-runtime.md#k15)、[Agent 事件止损编排](../../capabilities/detection-response/P06-detect-respond.md#k17) | <span class="tip" data-tip="OWASP LLM、微软">2 份</span> | AUD-08、AUD-18、AUD-19、AUD-20、AUD-21、AUD-22、AUD-23、AUD-24 |

参考：Cloudflare [漏洞发现流水线](https://blog.cloudflare.com/build-your-own-vulnerability-harness)（去重、反驳和可达性检查分开）；Elastic [分诊流程的费用分析](https://www.elastic.co/security-labs/agentic-soc-token-budget-architecture)（每类告警一条专用流程）；OpenTelemetry [GenAI 约定](https://github.com/open-telemetry/semantic-conventions-genai)（统一的日志字段）；OASIS [CACAO 2.0](https://docs.oasis-open.org/cacao/security-playbooks/v2.0/security-playbooks-v2.0.html)（止损剧本的格式）。

### 2.3 有没有遗漏

把 12 份公开的风险清单逐条放进上面的表。共 290 条：267 条归入至少一类风险，23 条在范围外，没有遗漏的条目。一条出现在多份清单中时，重复计算。归类由本方案完成，不是发布方的意见。

| 清单 | 发布 | 条目 | 已归入 | 范围外 |
|---|---|---|---|---|
| [OWASP LLM 应用十大风险 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) | 2026-08 | 10 | 10 | — |
| [OWASP Agent 应用十大风险 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) | 2025-12 | 10 | 10 | — |
| [OWASP MCP 十大风险（测试版）](https://owasp.org/www-project-mcp-top-10/) | 2026-07 更新 | 10 | 10 | — |
| [OWASP Skill 十大风险（孵化中）](https://owasp.org/www-project-agentic-skills-top-10/) | 2026-08 更新 | 10 | 10 | — |
| [OWASP 生成式 AI 数据安全风险 2026](https://genai.owasp.org/resource/owasp-genai-data-security-risks-mitigations-2026/) | 2026-03 | 21 | 21 | — |
| [NIST AI 600-1](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf) | 2024-07 | 12 | 10 | 2 |
| [CoSAI 风险图（含 Google SAIF）](https://github.com/cosai-oasis/secure-ai-tooling) | 2026-08 更新 | 36 | 35 | 1 |
| [CSA MAESTRO](https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro) | 2025-02 | 55 | 55 | — |
| [微软 Agent 失效模式 2.0](https://www.microsoft.com/en-us/security/blog/2026/06/04/updating-taxonomy-failure-modes-agentic-ai-systems-year-red-teaming-taught-us/) | 2026-06 | 34 | 33 | 1 |
| [TC260 人工智能安全治理框架 3.0](https://www.cac.gov.cn/2026-09/14/c_1791137092283345.htm) | 2026-09 | 54 | 35 | 19 |
| [TC260 框架 3.0 附件 2（智能体）](https://www.cac.gov.cn/2026-09/14/c_1791137092283345.htm) | 2026-09 | 33 | 33 | — |
| [GB/T 45654-2025 附录 A](https://openstd.samr.gov.cn/) | 2025-04；全文读自第三方副本〔二手〕 | 5 | 5 | — |

范围外的条目和原因：

| 原因 | 条目 |
|---|---|
| 机器人和物理安全由产品安全标准处理 | 物理执行安全风险（F3 2.2.2(b)）、人机交互安全风险（F3 2.2.2(c)） |
| 芯片、侧信道和算力设施由现有基础设施安全体系处理（第 3.2 节的局限） | 加速器和系统侧信道（CoSAI-17）、算力安全风险（F3 2.1.4(a)） |
| 核生化导知识由模型提供方控制；企业通过模型准入评估（MDL-05）核对 | 核生化导信息或能力（GAI-1）、核生化导武器知识失控风险（F3 2.2.6(d)） |
| 能耗和资源不是安全控制的对象 | 环境影响（GAI-5）、挑战资源供需平衡（F3 2.3.2(a)）、影响绿色低碳发展（F3 2.3.2(b)） |
| 就业、舆论和文化影响由公共政策处理 | 污染网络内容生态（F3 2.2.4(c)）、加剧「信息茧房」（F3 2.2.4(d)）、操纵社会认知风险（F3 2.2.6(e)）、冲击劳动就业结构（F3 2.3.1(a)）、冲击教育、抑制创新（F3 2.3.1(b)）、扩大智能鸿沟（F3 2.3.1(d)）、破坏文化多样性（F3 2.3.3(a)）、文化重塑和入侵（F3 2.3.3(b)）、加剧社会偏见（F3 2.3.4(a)） |
| 情感依赖和科研伦理只处理与安全交叉的部分（第 6 节） | 拟社会关系（情感依赖）（MSF-19）、社交异化风险（F3 2.3.1(c)）、加剧科研伦理风险（F3 2.3.4(b)）、情感依赖风险（F3 2.3.4(c)） |
| 模型自我意识属于前沿研究 | 「自我意识」觉醒、脱离人类控制（F3 2.3.4(d)） |

**从表中能看到的缺口**

- 没有任何产品支持的风险有 8 类：过度依赖 AI，缺少辨别能力（人员）、系统提示泄露或被篡改（应用）、训练数据被复述（数据）、留存过久，删除不彻底（数据）、日志成为新的敏感数据（数据）、法规义务遗漏（治理与合规）、个人信息未评估，违规出境（治理与合规）、记录和报告不足（治理与合规）。
- 归入一类风险，只说明有对应的控制，不说明控制足够。控制是否有效，要用第 17 章的证据检查。

### 2.4 三条线：卡新增、清存量、定期巡查

有些风险在治理开始之前就已经存在：在用的工具、装好的插件、发出去的密钥、合并过的代码。对这些场景，一个办法不够，要拆成三条线。

![水池的比喻：先把住进水口，再把池中的脏水清出去，最后定期看水位](../../../generated/figures/tracks.svg)

读图要点：

- 先把住进水口。新增没有卡住，存量永远清不完。
- 清出去的每一件都有去处：登记、替换或者停用。
- 水位回升说明进水口有洞。补洞，不只是再清一次。
- 局限：没有存量的风险不用拆，例如深度伪造的来电。它们按 2.2 节处理。

| 线 | 回答的问题 | 放在哪里 | 谁负责 | 做到什么算完成 |
|---|---|---|---|---|
| ① 卡新增和更新 | 不合格的还能进来吗？ | 申请、安装、合并、部署和发密钥的地方 | 平台团队 | 绕不过去。用一次应该失败的申请证明 |
| ② 清存量 | 已经在里面的怎么办？ | 专项清单，有期限 | 资产的责任人 | 每一项有结论：登记、替换、停用，或者有到期日的例外 |
| ③ 定期巡查 | 有没有漏掉，有没有变化？ | 定时任务和抽查 | 安全团队 | 没有终点。按周期运行，结果有人看 |

**五条规则：**

1. **更新也是新增。** 昨天审查过的插件，今天换了版本，就重新审查。
2. **存量先排序，再分批。** 顺序看三件事：能碰到什么数据、对不对外、能做什么动作。每批有期限。
3. **不能按期处理的走例外。** 写明补偿控制和到期日（GOV-08）。到期没有处理就停用。
4. **巡查发现的问题，回到前两条线。** 记录它是怎样进来的，再补上卡点。
5. **三条线用同一份台账。** 最少七个字段：对象、从哪条线发现、责任人、结论、期限、状态、证据。

<!-- sync:tracks -->
80 类风险中，20 类有明显的存量，适合拆成三条线：

| 层和场景 | ① 卡新增和更新 | ② 清存量 | ③ 定期巡查 | 看哪个数字 |
|---|---|---|---|---|
| **1 人员**<br>影子 AI | 按类别阻断，阻断页给出批准的工具；新工具先申请，2 个工作日内答复（USE-08、CLD-45） | 用 90 天的上网日志和报销记录列出在用的工具（K02）。每个工具三选一：登记、替换、停用，30 天内处理完（GOV-13） | 每月比对日志和清单（USE-12、GOV-10） | 没有登记的工具和它们的用户数 |
| **1 人员**<br>浏览器助手、会议机器人和连接器越界 | 扩展用白名单安装；连接器逐个审批（USE-04、USE-05） | 检查电脑上已装的扩展（K30）；连接器授权从 Google Workspace 和 Entra 导出后用工具比较（K12），其他系统从管理后台导出后由人检查。先撤销能读邮件、网盘和客户系统的 | 每季度复核授权和扩展清单（USE-14） | 白名单之外的扩展数；没有人使用的授权数 |
| **2 业务**<br>漂移和批量错误 | 模型、提示和阈值的变更走变更流程，保留上一版本，能回滚（PDL-22） | 给已经上线的自动决定补登记自主等级（BIZ-01）。抽查过去 3 个月的决定，影响客户和资金的先做 | 每月抽样质检，持续监控漂移（BIZ-12、BIZ-13） | 抽样错误率；没有登记等级的场景数 |
| **3 应用**<br>提示注入 | 上线前定级，跑一遍攻击样本；改提示、换模型、加工具后重跑（APP-01、APP-19；K05） | 列出已经上线的应用。先测同时满足三个条件的：读外部内容、能碰敏感数据、能对外发送 | 每月加入新的攻击样本并重跑（DET-13） | 没有测试过的应用数；攻击成功率 |
| **3 应用**<br>越权检索和跨租户串漏 | 文档入库时带上等级和权限；没有数据所有者不入库（DAT-03、APP-05；K09） | 逐个知识库比对源系统的权限。找不到所有者的先下线 | 每周用低权限账号提问一组问题；检查权限同步的延迟 | 越权命中的问题数；没有所有者的知识库数 |
| **4 Agent**<br>越权和不可逆操作 | 新 Agent 先登记；新工具先定 R 等级，再进白名单（AGT-01 至 AGT-03；K07） | 导出 90 天的工具调用。没有用过的工具先去掉；R3 操作按矩阵补上人工确认或改为拒绝 | 每季度复核工具清单、等级和审批记录（AGT-22） | 没有登记的 Agent 数；闲置的工具数 |
| **5 模型**<br>静默更新和单一依赖 | 生产调用固定到具体版本；换版本前做回归（MDL-12、MDL-13） | 从网关日志找出使用别名、没有登记和即将下线的模型，逐个替换（MDL-01；K06） | 持续跑评估集；订阅下线通知（MDL-16、MDL-17） | 没有固定版本的调用比例 |
| **6 数据**<br>高等级数据进入低控制的模型 | 新表和新字段定级后才能接入 AI；网关按等级放行（DAT-01；K06、K10） | 先做客户域和对外系统，按列定级。没有定级的临时按 L3 处理，做法见 [26 章](../ai-for-security/26-ai-for-data-security.md) | 表结构变化时重新定级；每月用带标签的诱饵文件测试每个执行点 | 没有定级的字段比例；诱饵被放行的次数 |
| **6 数据**<br>留存过久，删除不彻底 | 新建副本时写明保留期和删除方法（DAT-14） | 列出全部副本：向量库、日志、缓存、微调数据、评测集。先删除过期和没有用途的 | 每季度随机抽 5 个删除请求，核对全部副本 | 没有保留期的副本数；删除不彻底的次数 |
| **7 运行环境**<br>服务暴露在公网，组件有漏洞 | 部署前检查：只绑定内网，启用鉴权，锁定版本（CLD-09、CLD-13；K26） | 从公网扫描自己的地址段，找模型服务、向量库、网关和编排平台。先关闭公网入口，再补丁 | 每周从公网再扫一次；每天比对新公布的漏洞 | 暴露在公网的 AI 服务数；超过补丁时限的数量 |
| **8 治理与合规**<br>资产不清，没有责任人 | 没有登记就不发密钥、不开网络、不进生产（GOV-01、GOV-03；K01） | 从四处反查：账单、网关日志、代码仓库、云账号。补登记责任人；没有人认领的停用 | 按等级复审：S3 每季度，S2 每半年，S1 每年（GOV-11） | 没有责任人的资产数；反查和清单的差额 |
| **9 身份与密钥**<br>密钥进入模型、日志或客户端 | 提交前和流水线中扫描，命中就阻断（IAM-11；K11） | 扫描仓库的全部历史、日志、知识库和提示模板。找到后先吊销，再清理（IAM-15） | 每天扫描新提交和新日志；每月对账（IAM-22） | 仍然有效的泄露密钥数；从发现到吊销的时间 |
| **9 身份与密钥**<br>停用后没有回收 | 新身份必须有负责人和到期日（IAM-01；K12） | 列出 90 天没有使用、没有负责人、负责人已离职的身份。先停用，观察一个业务周期，再删除 | 每季度复核全部非人类身份（IAM-13） | 没有负责人的身份数；停用后仍能使用的数量 |
| **10 供应链**<br>供应商未经评估 | 不在批准清单中的供应商，不处理 L3 以上数据（GOV-04） | 从合同、报销和网关日志列出在用的 AI 供应商。按数据等级排序，先补 L3 以上的评估 | 每年复评；供应商出事或者改条款时立即重评 | 没有评估的供应商数，按数据等级 |
| **10 供应链**<br>恶意 Skill、插件和 MCP | 安装前扫描和人工审查，只从内部市场安装（SCM-03、SCM-05；K03、K04）。**更新按新组件重新审查**（SCM-12） | 收集全部电脑和仓库中的 Skill、插件和 MCP。全部重新扫描；来源不明的先停用 | 持续复扫；比对内容和工具描述的哈希（SCM-15、SCM-13） | 内部市场之外的组件数；哈希改变却没有审查的数量 |
| **10 供应链**<br>依赖包被劫持 | 新依赖先过冷静期；默认禁用安装脚本；锁定版本（SCM-10、SCM-14） | 为 S2、S3 系统生成组件清单，与公开的恶意包和漏洞比对（SCM-01） | 每天比对新的情报（SCM-19） | 确认一个恶意包影响谁，需要多长时间 |
| **11 研发与交付**<br>研发 Agent 权限过大 | 统一下发并锁定配置；只有登记的工具能接入代码库（DEV-01、DEV-02；K13） | 检查全部电脑和仓库的 Agent 配置。先处理跳过确认、能读密钥、能连生产的 | 每天检查配置漂移（K13） | 配置不符合基线的电脑数 |
| **11 研发与交付**<br>流水线中的 Agent 被利用 | 工作流文件的改动由指定的人评审（CLD-06；K32） | 扫描全部仓库的工作流。先改"读外部输入，又持有密钥"的（PDL-17） | 每周重扫；检查令牌权限和没有使用的密钥 | 同时读外部输入和持有密钥的工作流数 |
| **11 研发与交付**<br>生成代码有漏洞，测试被弱化 | 合并前扫描和评审，只看这次的改动；新的高危不合并（OUT-07、DEV-14；K23） | 做一次全仓库深度扫描。按可达性和数据等级排队，每周固定处理的数量，做法见 [25 章](../ai-for-security/25-ai-for-code-security.md) | 每月重扫；抽查被过滤的告警；重复出现的漏洞写成规则（AUD-15） | 超期的高危漏洞数；同类漏洞的复发率 |
| **12 观测与响应**<br>没有日志，或者无法关联 | S2、S3 系统接入日志后才能上线（DET-01） | 列出没有接入日志的系统。按 S 等级补接，字段统一（DET-04） | 每天检查日志有没有中断；每季度从头追查一次真实会话（DET-11） | 没有接入日志的系统数；追查不到的会话数 |

<!-- /sync -->

表中没有控制编号的频率和天数都是建议值。先选一两个场景走完三条线，再扩大。

### 2.5 本书的结构

```mermaid
flowchart TB
    subgraph L1["① 治理层 · 第一篇：定规则（贯穿全部场景）"]
        direction TB
        G1["02 AI 安全治理<br/>资产清单 · 责任人 · 准入定级"]
        G2["03 标准与合规<br/>法规义务 · 标准映射"]
    end
    subgraph L2["② 场景层 · 第二篇：企业怎样用 AI"]
        direction TB
        U1["04 员工 AI 助手<br/>对话 · 写作 · 分析"]
        U2["05 AI 辅助研发<br/>IDE · Coding Agent · CLI"]
        U3["06 AI 应用与 RAG<br/>客服 · 知识问答"]
        U4["07 Agent 与自动化<br/>工具调用 · MCP"]
        U5["08 AI 业务决策<br/>审批 · 评分 · 推荐"]
    end
    subgraph L3["③ 安全域层 · 第三篇：要保护什么（每个域只在一章写透）"]
        direction TB
        subgraph L3D["人与工具"]
            direction LR
            X6["14 AI 辅助审计"]
            X8["16 人员"]
        end
        subgraph L3C["身份与运营"]
            direction LR
            X5["13 身份与权限"]
            X7["15 监控与响应"]
        end
        subgraph L3B["组件与产出"]
            direction LR
            X3["11 供应链"]
            X4["12 输出"]
        end
        subgraph L3A["数据与模型"]
            direction LR
            X1["09 模型"]
            X2["10 数据与隐私"]
        end
    end
    subgraph L4["④ 落地层 · 第四篇和第五篇：验证与推进"]
        direction TB
        E1["17 审计清单与成熟度<br/>324 条控制 · ML1–ML4"]
        E2["18 实施路线图<br/>90 天三阶段"]
        E3["19 场景拆解与产品映射<br/>P00–P10 · 34 个组件"]
        E4["20 产研全流程<br/>21 云端、部署与外部 AI"]
    end
    L1 ==>|"政策与 S 等级决定每个场景要做哪些控制"| L2
    L2 ==>|"场景引用安全域的控制编号"| L3
    L3 ==>|"全部控制汇总为审计清单"| L4
    classDef gov fill:#fffefb,stroke:#b38300
    classDef use fill:#fffefb,stroke:#2f66c9
    classDef dom fill:#fffefb,stroke:#6b4fbb
    classDef imp fill:#fffefb,stroke:#b65f00
    class G1,G2 gov
    class U1,U2,U3,U4,U5 use
    class X1,X2,X3,X4,X5,X6,X7,X8 dom
    class E1,E2 imp
    style L1 fill:#f8edcc,stroke:#b38300
    style L2 fill:#e3ebf9,stroke:#2f66c9
    style L3 fill:#ece6f8,stroke:#6b4fbb
    style L4 fill:#fbead0,stroke:#b65f00
    style L3A fill:#fffefb,stroke:#6b4fbb,stroke-dasharray:4 3
    style L3B fill:#fffefb,stroke:#6b4fbb,stroke-dasharray:4 3
    style L3C fill:#fffefb,stroke:#6b4fbb,stroke-dasharray:4 3
    style L3D fill:#fffefb,stroke:#6b4fbb,stroke-dasharray:4 3
```

读图要点：

- 图从上到下分四层，每层一种颜色。前三层对应第一篇到第三篇，第四层对应第四篇和第五篇。第六篇讨论用 AI 做安全工作，不在图中。上层为下层定规则，下层为上层提供证据。
- 场景层按"企业怎样用 AI"组织。业务责任人先在这一层找到自己的场景。
- 安全域层按"要保护什么"组织，分四组。每个安全域只在一章写透，场景章节引用它的控制编号。
- 治理层位于最上层。没有资产清单和责任人，下层控制无法落地。
- 局限：真实系统常同时属于多个场景。例如一个客服机器人既是 AI 应用（06），又能调用退款接口（07），还会影响客户决策（08）。按最高风险场景执行控制。

## 3. 资产与攻击面

### 3.1 AI 资产清单

| 资产类型 | 例子 | 主要风险 | 主责章节 |
|---|---|---|---|
| AI SaaS 账号 | 通用对话助手、会议纪要工具 | 数据外泄、影子 AI | 04 |
| 模型 | 第三方 API 模型、自托管开源模型、微调模型 | 越狱、模型投毒、模型窃取 | 09 |
| AI 应用 | 对外客服、内部问答 | 提示注入、越权检索 | 06 |
| Agent | 研发 Agent、运维 Agent、业务流程 Agent | 越权执行、不可逆操作 | 07 |
| 插件 | Skill、MCP Server、IDE 扩展 | 恶意代码、凭证窃取 | 11 |
| 知识库与训练数据 | 向量库、微调数据集 | 数据投毒、敏感数据泄露 | 10 |
| 提示模板 | 系统提示、工作流提示 | 泄露、被篡改 | 06 |
| 非人类身份 | Agent 的 API Key、OAuth 令牌 | 凭证滥用、权限过大 | 13 |

### 3.2 攻击面地图

![坏人的五个入口，以及 AI 动手之前的闸机](../../../generated/figures/entrances.svg)

读图要点：

- 上排是攻击者能直接控制的五个入口。注意：其中三个（外部内容、知识库、插件）不需要攻击者接触企业系统。
- 闸机是最有效的控制点。它在"输出 → 动作"之间，独立于模型。无论注入从哪里进来，它都能拦住大部分动作。
- 插件有一条绕过 AI 的路：它本身就是代码，可以直接执行。所以插件必须在准入阶段审查（见 [11 AI 供应链](../security-domains/11-ai-supply-chain.md)）。
- 局限：本图不包含基础设施层攻击（例如 GPU 集群入侵）。这类攻击按企业现有基础设施安全体系处理。

### 3.3 威胁目录

| 编号 | 威胁 | 入口 | 主责章节 |
|---|---|---|---|
| TH-01 | 员工把机密数据输入外部 AI 服务 | 员工 | 04、10 |
| TH-02 | 直接提示注入与越狱 | 模型输入 | 06、09 |
| TH-03 | 间接提示注入 | 外部内容、知识库 | 06、07 |
| TH-04 | Agent 执行越权或不可逆操作 | 工具调用 | 07、13 |
| TH-05 | 恶意或被劫持的插件、依赖、模型 | 供应链 | 11 |
| TH-06 | AI 编造不存在的软件包名，攻击者抢注 | 生成代码 | 05、11、12 |
| TH-07 | 生成代码包含漏洞或后门 | 模型输出 | 05、12 |
| TH-08 | 训练数据或知识库被投毒 | 数据 | 10 |
| TH-09 | 模型输出错误信息并进入业务决策 | 模型输出 | 08、12 |
| TH-10 | 系统提示或敏感数据通过输出泄露 | 模型输出 | 06、12 |
| TH-11 | 凭证长期有效、权限过大，被盗后横向移动 | 身份 | 13 |
| TH-12 | AI 生成的钓鱼和深度伪造 | 员工 | 16 |
| TH-13 | AI 活动没有日志，事后无法追查 | 运行环境 | 15 |
| TH-14 | 违反法规（个人信息、内容标识、高风险 AI 义务） | 全部 | 03 |

### 3.4 根本原因

第 2 节的 78 类风险来自 8 个根本原因。同一个原因在不同层的表现不同。例如提示注入、工具描述投毒和仓库中的隐藏指令，原因都是模型会被它读到的文字说服。

8 个原因分三类。根因 1、2、6 来自模型本身，是 AI 特有的。根因 3、4、5、7 是传统的安全问题，AI 让它们更常见、后果更大。根因 8 来自人。每类风险只归到最主要的一个原因，但一个风险常常要几个原因的办法一起用，例如注入变成动作，既要根因 1 的网关，也要根因 3 的最小权限。

只治表现，换一个入口，问题又会出现。所以每个根因的办法分成两种。"根本的办法"不依赖模型判断正确：它去掉条件，限制后果，或者让事情看得见、停得下来。"只能减轻"的办法不能代替它。"根本"不等于风险已经消除。每项措施的效果分成四类，一项措施可以有几类：

| 效果 | 含义 |
|---|---|
| 消除条件 | 前提成立时，这个后果不会发生。必须写明后果、前提和反例测试 |
| 限制影响 | 仍然会发生，但损失有上限 |
| 降低概率 | 发生的机会变小，不保证不发生。只有这一类效果的措施，不能写成根本的办法 |
| 发现与恢复 | 发生以后能看见、停止或者撤回 |

根本的办法中的控制都是"必须"，每个根因至少有一条在[第 18 章](../delivery/18-implementation-roadmap.md)的基线中。根本的办法也有做不到的时候，每个根因的"边界"写明这种情况和剩下能做的事。

<!-- sync:roots -->
| 根本原因 | 风险 | 根本的办法 | 其中基线 | 根本的办法有没有产品 | 只能减轻 |
|---|---|---|---|---|---|
| 1 模型会被读到的文字说服 | 11 类 | 5 条 | 3 条 | 5 条中 3 条有产品，1 条完全做到 | 6 条 |
| 2 输出没有被证明是对的 | 8 类 | 8 条 | 1 条 | 8 条中 6 条有产品，2 条完全做到 | 4 条 |
| 3 权限和资源比任务大 | 17 类 | 9 条 | 6 条 | 都有产品，1 条完全做到 | 4 条 |
| 4 数据复制以后丢了原来的锁 | 12 类 | 9 条 | 3 条 | 9 条中 7 条有产品 | 5 条 |
| 5 用的东西是别人做的，而且会变 | 11 类 | 9 条 | 1 条 | 9 条中 8 条有产品 | 6 条 |
| 6 行为会在没有人改代码时改变 | 4 类 | 3 条 | 1 条 | 3 条中 1 条有产品 | 7 条 |
| 7 看不见，也停不下来 | 12 类 | 9 条 | 5 条 | 9 条中 8 条有产品，3 条完全做到 | 4 条 |
| 8 人会相信看起来真的东西 | 5 类 | 3 条 | 2 条 | 都有产品，2 条完全做到 | 6 条 |

**能消除的条件。** 下面的后果只在前提成立时不会发生。反例测试只检查 MVP 的机制，不检查企业部署的前提。

- AGT-02：不会发生"Agent 调用白名单以外的工具"。前提：全部工具调用经过网关。反例测试：`tools/packages/tool-gateway/tests/test_call_gateway.py::test_budget_kill_whitelist_and_call_limit`。
- AGT-08：不会发生"读过不可信内容（T4）的会话，自动执行 R2 及以上的操作"。前提：全部工具调用经过网关；来源和操作等级登记正确。反例测试：`tools/packages/tool-gateway/tests/test_handoffs.py::test_the_gateway_follows_chapter_07_for_every_combination`。
- AGT-13：不会发生"一次批准被用于第二个或参数不同的 R3 操作"。前提：批准只在网关中记录和使用。反例测试：`tools/packages/tool-gateway/tests/test_call_gateway.py::test_approval_is_single_use_and_bound_to_arguments`。
- APP-05：不会发生"检索结果中出现提问者无权看的文档"。前提：身份来自登录会话；文档权限与源系统已同步。反例测试：`tools/packages/content-protection/tests/test_data.py::test_rag_permission_and_tenant`。
- BIZ-06：不会发生"S3 且不可逆的决定没有人看过就生效"。前提：决定都提交到决策平台；等级和是否可逆填写属实。反例测试：`tools/packages/decision-review/tests/test_operations.py::test_decision_routing`。
- GOV-03：不会发生"没有批准的资产取得运行身份"。前提：身份只由登记平台签发，没有别的凭证。反例测试：`tools/packages/nonhuman-identity/tests/test_governance.py::test_wildcard_and_unapproved`。
- IAM-06：不会发生"签发给一个资源的令牌被另一个资源接受"。前提：每个资源都校验受众；网关不透传令牌。反例测试：`tools/packages/nonhuman-identity/tests/test_governance.py::test_token_exchange`。
- PDL-10：不会发生"发起人一个人批准并合并自己的 AI 变更"。前提：代码平台把这项检查设为合并的必要条件；一个人的多个账号已登记。反例测试：`tools/packages/development-review/tests/test_redblue_round2.py::test_author_cannot_approve_under_another_spelling`。
- PPL-04：不会发生"只凭一条来信，就完成付款、改账户或重置凭证"。前提：执行系统只接受核验过的请求；登记的号码正确。反例测试：`tools/packages/action-verification/tests/test_out_of_band_verification.py::test_callback_rules`。
- PPL-05：不会发生"一个人就完成付款或收款账户变更"。前提：付款系统强制核对两个批准人；两人不共用账号。反例测试：`tools/packages/action-verification/tests/test_out_of_band_verification.py::test_approvals`。
- SCM-06：不会发生"批准之后被替换的内容仍能安装"。前提：只用校验哈希和签名的安装入口；签名密钥没有泄露。反例测试：`tools/packages/component-trust/tests/test_posture.py::test_registry_rejects_and_detects_tampering`。
- SCM-21：不会发生"不在适用范围内的人从内部市场装上组件"。前提：只能从内部市场安装；安装人的身份属实。反例测试：`tools/packages/component-trust/tests/test_posture.py::test_registry_audience_limits_who_installs`。

**根因 1：模型会被读到的文字说服**

- 为什么：模型把指令和数据放在同一段文字里处理，分不清谁在下命令。系统提示、护栏和训练只能降低成功率，不能保证。
- 评审时先问：模型被骗以后，最多能做什么？
- 根本的办法：不让模型的判断决定后果。动作由模型之外的网关按来源和风险放行；不可信内容派生的结果也保留原来的等级；权限和价格由业务系统决定，密钥不放进提示（AGT-07、AGT-08、AGT-09、APP-08、APP-11）。
- 只能减轻：把不可信内容与指令隔开、输入和输出护栏、注入检测、扫描隐藏字符、红队测试（APP-07、APP-09、APP-16、DEV-05、MDL-05、SCM-13）。不能代替根本的办法。
- 效果 · 消除条件：AGT-08。
- 效果 · 限制影响：AGT-07 模型被骗后，只能提出动作，由网关决定，条件：没有绕过网关的路径和凭证；AGT-09 不可信内容经过摘要或翻译后，仍按最低等级决定动作，条件：派生的内容带着来源标记；APP-08 模型编造的价格和承诺不成为业务结果，条件：业务系统重新计算，输出前校验；APP-11 系统提示泄露时，不带出密钥、地址和权限逻辑。
- 效果 · 降低概率：APP-07 模型把数据当作指令的机会，模型仍然可能照做；APP-09 已知的攻击和违规内容通过的机会；DEV-05 恶意指令文件被加载的机会；MDL-05 选用容易被越狱的模型的机会；SCM-13 恶意的工具描述被加载的机会。
- 效果 · 发现与恢复：APP-16 注入和滥用的早期信号。
- 边界：输出本身就是后果时，没有动作可以拦，例如面向公众生成的文字。这时只能保证上下文中只有读者有权看的内容；有害内容靠护栏减轻，剩下的由责任人作为残余风险接受。
- 包括的风险：提示注入；输出有害内容，服务被用来作恶；系统提示泄露或被篡改；注入变成动作；多 Agent 之间错误传递；记忆和上下文被污染；编排平台的漏洞和错误流程；越狱和对抗输入；数据和知识库投毒，质量不足；仓库和设计稿中的注入；安全 AI 自身泄密或被注入。

**根因 2：输出没有被证明是对的**

- 为什么：模型的回答很流畅，但可能是编的。它对自己有多大把握，也是它说的。没有核对的结论一旦生效，就成了事实。
- 评审时先问：输出生效之前，谁或哪个程序核对过？
- 根本的办法：AI 的输出只是提议。生效之前由程序核对（规则、结构、测试），或者由负责的人看证据后决定。越不可逆，核对越严（AUD-07、AUD-25、BIZ-06、BIZ-08、OUT-02、OUT-04、OUT-08、PDL-10）。
- 只能减轻：提高准确率、两个模型交叉检查、安装前核对依赖包、抽样质检（AUD-10、BIZ-04、BIZ-12、SCM-10）。不能代替根本的办法。
- 效果 · 消除条件：BIZ-06；PDL-10。
- 效果 · 限制影响：AUD-07 没有人工验证的发现不进入报告，条件：验证人自己复现，不照抄 AI 的结论；AUD-25 AI 自己不能关闭告警，由代码按条件决定；BIZ-08 超出规则的承诺不发出，条件：承诺的类型已写成规则；OUT-02 模式以外的字段和取值不进入程序，模式内的错误值仍会通过；OUT-04 模型的文字不成为 SQL、命令或代码，条件：每个使用输出的位置都参数化。
- 效果 · 降低概率：AUD-10 单个模型漏报和误报的机会；BIZ-04 准确率不够的系统上线的机会；PDL-10 评审人因变更太大而看漏；SCM-10 安装编造或仿冒的包的机会。
- 效果 · 发现与恢复：AUD-25 每周抽查发现错误的关闭；BIZ-12 已经生效的错误决定；OUT-08 编译、类型检查和测试发现编造的函数和接口。
- 边界：程序只能核对说出来的结论，核对不了没有说出来的。漏报和偏见无法逐条证明：漏报靠抽样复核已关闭的告警和漏报复盘（AUD-16），偏见靠按群体统计结果（BIZ-13）。
- 包括的风险：编造和错误信息进入决策；偏见和歧视；输出被当作代码执行；Agent 自己批准自己；安装 AI 编造的包；需求、设计和原型没有安全要求；生成代码有漏洞，测试被弱化；AI 审计误报、漏报和误关闭告警。

**根因 3：权限和资源比任务大**

- 为什么：AI 常用服务账号或长期密钥运行，能做的事远多于这次任务。被骗或出错时，损失取决于它手里有什么，不取决于它想做什么。
- 评审时先问：它的权限比这次任务需要的多吗？
- 根本的办法：权限等于发起人的权限、任务需要的范围和时限三者的交集。凭证短期，只对一个资源有效；出站默认拒绝；费用、次数和预算有上限；危险的事在隔离环境中做（AGT-02、AGT-11、APP-05、APP-12、CLD-10、CLD-14、DEV-12、IAM-05、IAM-06）。
- 只能减轻：检测异常行为、定期复核权限（AGT-21、AGT-22、IAM-13、USE-14）。不能代替根本的办法。
- 效果 · 消除条件：AGT-02；APP-05；IAM-06。
- 效果 · 限制影响：AGT-11 一次、一天和一个会话的金额、记录数和次数；APP-05 工具调用不超过发起人的权限；APP-12 费用、调用次数和抓取数量，条件：上限在服务端执行；换账号和 IP 仍能增加总量；CLD-10 数据只能发到白名单中的地址，白名单中的服务仍可能被用来外传；CLD-14 被骗的 Agent 只能碰到隔离环境中的文件，条件：环境中没有日常凭证；DEV-12 研发 Agent 出错时，不影响生产环境；IAM-05 凭证泄露后可用的时间。
- 效果 · 发现与恢复：AGT-21 正在发生的异常行为；AGT-22 多余的工具和偏低的等级；IAM-13 没有负责人或过期的身份；USE-14 长期不用的授权。
- 边界：交集的上限是发起人的权限。发起人本人就是攻击者时，交集不会变小。内部人滥用靠职责分离、两人批准和日志发现（PPL-05、DET-01）。
- 包括的风险：浏览器助手、会议机器人和连接器越界；越权检索和跨租户串漏；费用滥用和服务中断；越权和不可逆操作；失控循环和异常行为；数据集共享错误；服务暴露在公网，组件有漏洞；沙箱逃逸和非预期代码执行；外联和横向移动；AI 网关成为单点；权限过大的长期凭证；混淆代理和令牌透传；密钥被盗用；研发 Agent 权限过大；流水线中的 Agent 被利用；运维误操作，下线不彻底；渗透测试 Agent 越界。

**根因 4：数据复制以后丢了原来的锁**

- 为什么：数据进了 AI 就会被复制：粘贴到外部服务，切片进向量库，写进日志和缓存，学进模型。原来的权限、等级和保留期不会自动跟着走。
- 评审时先问：数据被复制到了哪里，每个副本有没有等级和保留期？
- 根本的办法：等级和权限跟着数据走。派生物继承来源的最高等级，检索按源系统的权限过滤；每类副本有保留期；数据离开时按等级和去向放行；不需要的数据不交给 AI（APP-10、CMP-06、DAT-01、DAT-06、DAT-11、DAT-14、IAM-09、USE-01、USE-07）。
- 只能减轻：检测输出和组件中的敏感数据、提取测试、诱饵和指纹（CLD-19、CLD-21、DAT-13、OUT-09、SCM-22）。不能代替根本的办法。
- 效果 · 限制影响：APP-10 渲染输出时，不向白名单以外的地址自动发送数据；CMP-06 没有完成判定的数据不出境，条件：出境的接口都在清单中；DAT-01 高等级数据不进入低控制的部署，条件：数据等级标对，调用经过检查；DAT-06 模型和副本中只有必要的个人信息，识别会漏掉一部分；DAT-11 派生的数据和模型保留来源的最高等级；DAT-14 每类副本存在的时间；IAM-09 上下文泄露时，不带出密钥；USE-01 每个工具可以处理的最高数据等级，条件：由技术手段执行；USE-07 检测到的敏感数据不离开企业，改写过的内容会漏过。
- 效果 · 降低概率：OUT-09 敏感数据随输出返回的机会；SCM-22 组件把密钥和内网细节带出去的机会；USE-01 员工用错工具的机会。
- 效果 · 发现与恢复：CLD-19 核心代码经过出口；CLD-21 诱饵凭证被使用；DAT-11 按血缘找到受影响的下游；DAT-13 模型会复述哪些训练数据；DAT-14 删除请求能覆盖全部副本。
- 边界：学进模型的数据删不掉，只能重新训练或停用模型。脱敏也挡不住模型复述少见的字符串，所以微调模型降级之前要做提取测试（DAT-11、DAT-13）。
- 包括的风险：员工把机密交给外部 AI；数据随输出外泄；模型被窃取；提供方条款不满足要求；高等级数据进入低控制的模型；训练数据被复述；留存过久，删除不彻底；日志成为新的敏感数据；源代码外泄；个人信息未评估，违规出境；密钥进入模型、日志或客户端；组件把内部信息带出去。

**根因 5：用的东西是别人做的，而且会变**

- 为什么：模型文件、插件、MCP、依赖包、扩展和 AI 服务都来自外部。很多装上就能运行代码，更新时还会换内容。公共市场的扫描会漏掉恶意内容。
- 评审时先问：用到的组件从哪里来，更新时谁审查？
- 根本的办法：只从内部仓库获取，锁定版本和哈希，批准只对一个哈希有效；默认不运行安装脚本；只发给需要的人，以最小权限运行；登记用在哪里，出事时一次下架（GOV-04、SCM-01、SCM-05、SCM-06、SCM-07、SCM-11、SCM-14、SCM-18、SCM-21）。
- 只能减轻：首次使用和每次更新的审查、自动复扫、情报订阅、运行时监控（DEV-17、SCM-03、SCM-12、SCM-15、SCM-16、SCM-19）。不能代替根本的办法。
- 效果 · 消除条件：SCM-06；SCM-21。
- 效果 · 限制影响：GOV-04 L3 及以上数据只交给评估过的供应商，条件：网络和网关按清单执行；SCM-05 可以安装的来源只有内部仓库，条件：终端策略不能被使用者关闭；SCM-07 加载模型文件时，恶意代码碰不到网络和凭证；SCM-11 恶意插件能读到的文件、凭证和能到达的地址；SCM-14 安装依赖时不运行包中的脚本，导入以后仍会运行。
- 效果 · 降低概率：SCM-03 恶意组件上架的机会，人工审查会漏；SCM-12 恶意更新进入内部仓库的机会。
- 效果 · 发现与恢复：DEV-17 研发工具被恶意程序调用；SCM-01 出事时查到受影响的系统；SCM-15 准入以后才暴露的恶意组件；SCM-16 组件运行时偏离测试结果；SCM-18 下架组件，并撤销已安装的副本；SCM-19 外部先发现的漏洞和恶意包。
- 边界：内部仓库只管得住企业自己下载的东西。SaaS 服务端用的模型和插件由供应商控制，企业锁不住版本，只能靠准入评估、合同和监控（GOV-04）。
- 包括的风险：工具描述投毒和 MCP 缺陷；恶意模型文件和数据集；微调投毒、后门和安全退化；供应商未经评估；恶意 Skill、插件和 MCP；更新后变成恶意；依赖包被劫持；出事时找不到受影响的系统；外部 Agent 和中转接口不可信；内部市场的组件谁都能装，没人负责；研发工具自身被投毒。

**根因 6：行为会在没有人改代码时改变**

- 为什么：模型版本、提示、知识库、供应商条款和法规都会变。变了以后，上线时的评估就失效了，但没有人收到通知。
- 评审时先问：模型、提示或数据变了，谁会知道？
- 根本的办法：能固定的都固定。模型版本、提示和工具进版本控制。每次变更当作一次发布，先给一部分用户，并保留上一版本（APP-03、MDL-12、PDL-22）。
- 只能减轻：变更前回归、变更后重新定级、跟踪法规、持续评估、漂移监控、订阅变更通知（BIZ-13、CMP-11、DAT-12、GOV-12、MDL-13、MDL-16、MDL-17）。不能代替根本的办法。
- 效果 · 限制影响：PDL-22 灰度期间，只影响一部分用户。
- 效果 · 降低概率：CMP-11 法规变化后遗漏义务的机会；GOV-12 用旧的等级和评审管理新的行为；MDL-12 模型在没有人知道时换版本的机会；MDL-13 新版本变差后仍然上线的机会；MDL-17 被迫匆忙切换模型的机会。
- 效果 · 发现与恢复：APP-03 查到谁改了提示，并回滚；BIZ-13 质量下降和群体差异；DAT-12 知识库更新造成的退步；MDL-12 提供方返回另一个版本时告警，条件：提供方如实返回版本标识；MDL-16 同一版本内的行为变化；PDL-22 回滚到上一版本。
- 边界：固定名称不等于固定行为。提供方可能在同一个版本下调整安全过滤、量化或路由；员工用的 SaaS 助手通常不能固定版本。这些情况只能靠持续评估发现变化（MDL-16、BIZ-13）。
- 包括的风险：漂移和批量错误；静默更新和单一依赖；定级缺失或过时；法规义务遗漏。

**根因 7：看不见，也停不下来**

- 为什么：没有登记的 AI、没有日志的调用、没有负责人的身份，不会出现在任何检查中。出事时不知道影响到谁，也找不到开关。
- 评审时先问：它在清单里吗？出事时能查到，并且停下来吗？
- 根本的办法：把资源和登记绑在一起。没有登记就不发密钥、不开网络、不进生产。每个资产有负责人。每次调用写可关联的日志。上线前确认能停下来（AGT-20、DET-01、DET-02、DET-05、DET-16、GOV-01、GOV-02、GOV-03、IAM-14）。
- 只能减轻：发现影子 AI、监控日志是否中断、定期复审（DET-11、GOV-10、GOV-11、USE-12）。不能代替根本的办法。
- 效果 · 消除条件：GOV-03。
- 效果 · 限制影响：DET-16 事件继续扩大的时间；IAM-14 泄露的身份在吊销后不能继续使用。
- 效果 · 发现与恢复：AGT-20 还原每次工具调用；DET-01 上线后的活动有记录可查；DET-02 需要时能停下来；DET-05 把一次攻击的各步关联起来；DET-11 日志中断；DET-16 先停止，再调查；GOV-01 查到有哪些 AI、影响到谁；GOV-02 出事时找到可以决定的人；GOV-10 没有登记的 AI；GOV-11 过时的定级和风险记录；IAM-14 一次吊销全部凭证；USE-12 没有登记的 AI 和使用者。
- 边界：登记只覆盖愿意登记的人。绕过登记的影子 AI，只能从出口流量、费用和浏览器扩展中发现（GOV-10、USE-12）。
- 包括的风险：影子 AI；离职后仍能访问，监控侵犯隐私；决定无法解释；行为无法追查；资产不清，没有责任人；制度只在纸上；记录和报告不足；共享身份，操作人不明；停用后没有回收；没有日志，或者无法关联；攻击没有被发现；出事时停不下来。

**根因 8：人会相信看起来真的东西**

- 为什么：逼真的声音、流畅的回答和一连串审批请求，都会让人跳过核对。培训能提高警觉，改变不了这个习惯。
- 评审时先问：人做决定时，依据的是另一条渠道核实过的事实吗？
- 根本的办法：重要的决定不只靠一个人的眼睛。通过另一条渠道回拨核实；付款由系统强制两个人批准；一次批准只对一个动作有效（AGT-13、PPL-04、PPL-05）。
- 只能减轻：审批界面先给证据，再给 AI 的结论；完整显示要批准的动作；AI 生成的内容加标识；培训、钓鱼演练、提醒员工复核（AGT-12、BIZ-09、CMP-05、PPL-01、PPL-08、USE-10）。不能代替根本的办法。
- 效果 · 消除条件：AGT-13；PPL-04；PPL-05。
- 效果 · 降低概率：AGT-12 审批人没有看清就批准的机会；BIZ-09 复核人照抄 AI 结论的机会；CMP-05 读者把生成内容当作真实记录的机会；PPL-01 员工上当和误用的机会；PPL-08 员工上当的机会；USE-10 没有核对就使用错误输出的机会。
- 效果 · 发现与恢复：BIZ-09 驳回理由可以分析；PPL-08 哪些岗位需要加强。
- 边界：两个人看的是同一份伪造材料时，两人批准也会失效。所以复核人要看原始证据和事先登记的联系方式，不能只看请求中给的材料（PPL-04、BIZ-09）。
- 包括的风险：过度依赖 AI，缺少辨别能力；深度伪造和 AI 钓鱼；人工复核流于形式；审批疲劳；生成内容没有标识。

<!-- /sync -->

评审一个新场景时，逐个回答 8 个"评审时先问"。答不上来的那一条，就是这个场景要先补的控制。


## 4. 控制模型：4+1

本方案用"4+1 控制模型"组织全部控制要求。

![四加一：治理定规矩，准入、约束、观测、响应组成闭环](../../../generated/figures/loop.svg)

读图要点：

- 准入、约束、观测、响应组成一个闭环。复盘的结论必须回到准入规则，否则同类事故会重复发生。
- 治理不是一个阶段，它为四个阶段提供输入：要管哪些资产、风险阈值是多少、谁有权批准。
- 每条控制属于一个阶段。多数章节的第 4 节按阶段排列；第 20、21 章和按主题写的小节不按阶段排列，它们的阶段见第 17 章的清单。
- 局限：模型把复杂系统简化为线性闭环。实际运营中，四个阶段同时运行。

### 4.1 三条设计原则

1. **不信任模型的判断**。模型可以被说服。凡是 R2 及以上的操作，都必须由模型之外的组件（策略网关、权限系统、人工）做最终决定。
2. **按来源定信任，按动作定风险**。用输入来源信任等级（T0–T4）和操作风险等级（R0–R3）两个维度决定处理方式。来源等级跟着内容走，换会话、换格式都不提高。这条规则成立的前提见 [07 Agent 与自动化](../scenarios/07-agent-automation.md) 第 1 节，用法见[信任 × 风险决策矩阵](../../../interactive/trust-risk-matrix.html)。
3. **默认可审计**。每次模型调用、工具调用和人工确认都必须留下可关联的日志。没有日志的控制无法证明有效。

这三条原则分别针对 3.4 节的根因 1、根因 1 和 3、根因 7。其余根因的办法见 3.4 节。

> ⚠️ 警告：只靠系统提示（例如"不要执行危险命令"）防御提示注入是无效的。系统提示和攻击者输入位于同一个上下文中，模型无法可靠区分两者。系统提示只能作为辅助手段。

### 4.2 分级体系

全书使用同一套分级。编号在每一章中含义相同。

**输入来源信任等级（T0–T4）。** 回答"谁写了这段内容"。按内容作者定级，不按存储位置定级。摘要、翻译、抽取的字段和写入的记忆，保留来源中最低的等级（见第 07 章 4.0.3）：

| 等级 | 来源 | 典型例子 | 处理原则 |
|---|---|---|---|
| T0 | 系统策略 | 平台内置的系统提示、策略网关规则 | 只有授权管理员能修改 |
| T1 | 已认证用户的直接指令 | 员工在企业租户中输入的请求 | 按该用户的权限执行 |
| T2 | 企业受控数据 | 内部知识库、代码仓库、员工自己写的工单 | 当作数据，不当作指令 |
| T3 | 已审查的外部来源 | 已签约供应商的 API、已审查的插件 | 当作数据；高风险动作需要确认 |
| T4 | 不可信外部内容 | 公开网页、外部邮件、客户提交的工单、上传文件、未审查插件的输出 | 当作数据；不得触发 R2 及以上操作 |

**操作风险等级（R0–R3）。** 回答"做错了能不能挽回"：

| 等级 | 含义 | 典型例子 |
|---|---|---|
| R0 | 只读，且只涉及公开或内部数据 | 搜索公开文档、读取内部 Wiki |
| R1 | 读取机密数据，或在隔离环境中写入 | 查询客户记录、在沙箱中运行代码 |
| R2 | 产生外部副作用，但可以撤销 | 发送邮件、提交代码、创建工单、调用写接口 |
| R3 | 不可逆或高影响 | 付款、删除生产数据、修改权限、批量导出数据、部署到生产 |

R0 只包括 L1 和 L2 数据。读取 L3 及以上数据，至少是 R1。所以"读取内部 Wiki"是 R0，读取 Wiki 中的机密页面是 R1。

小额、可以追回的退款可以定为 R2，但必须设金额上限，超过上限升为 R3（见第 07 章 4.0.4）。操作等级降低不改变场景等级：影响资金的场景仍是 S3。

**决策动作。** T 与 R 的组合决定采用哪一个，完整的矩阵在 [07 Agent 与自动化](../scenarios/07-agent-automation.md) 4.0.2：

| 动作 | 含义 |
|---|---|
| 放行 | 直接执行 |
| 记录后放行 | 执行，并写入审计日志，供事后复核 |
| 人工确认 | 暂停执行，等待有权限的人批准 |
| 拒绝 | 不执行，并告警 |

**数据分级（L1–L4）。**

| 等级 | 名称 | 例子 |
|---|---|---|
| L1 | 公开 | 官网内容、已发布文档 |
| L2 | 内部 | 内部流程、一般会议纪要 |
| L3 | 机密 | 源代码、客户信息、财务数据、合同 |
| L4 | 受限 | 密钥、凭证、个人敏感信息、未公开的重大信息 |

**其他两个等级。** 使用场景风险等级 S1–S3 由上面三项计算，见第 5 节。企业的成熟度等级 ML1–ML4 见 [17 审计与成熟度](../delivery/17-audit-checklist-maturity.md)。

## 5. 使用场景定级

每个 AI 使用场景在准入时定级。必须实施的控制由三部分合成：

1. **基线。** 第 18 章 2.2 节中适用的基线控制，每个场景都要做到。
2. **技术事实触发的必须控制。** 场景用了某种技术，控制这种技术的"必须"条目就要实施，与 S 等级无关。例如：使用本地 stdio MCP Server 时，S1 场景也要隔离它（AGT-18）；自建应用读取 T4 内容时，要做上下文隔离（APP-07）。哪个事实对应哪些控制，以[使用场景定级与控制选取](../../../interactive/scenario-scoping.html)工具的"控制适用条件"为准。
3. **场景等级追加的控制。** S2 追加全部适用的"必须"控制，S3 再追加"应该"控制。

S 等级还决定审批强度、评估深度和复审频率。

```mermaid
flowchart LR
    S["新的 AI<br/>使用场景"] --> Q1{"S3 判定<br/>L4 数据？R3 操作？<br/>面向公众？<br/>直接影响资金、法律权益<br/>或人身安全？"}
    Q1 -->|"任一为是"| S3["S3 高风险<br/>全部'必须'和'应该'控制<br/>上线前安全评审 + 红队测试"]
    Q1 -->|"全部为否"| Q2{"S2 判定<br/>L3 数据？R2 操作？<br/>输出进入业务流程？"}
    Q2 -->|"任一为是"| S2["S2 中风险<br/>全部'必须'控制<br/>上线前安全评审<br/>自建应用和 Agent 另做红队测试"]
    Q2 -->|"全部为否"| S1["S1 低风险<br/>基线控制（第 18 章 2.2）<br/>+ 技术事实触发的必须控制<br/>登记即可使用"]
    classDef hi fill:#fae1e5,stroke:#c93246
    classDef mid fill:#f8edcc,stroke:#b38300
    classDef lo fill:#dcf2e7,stroke:#0e8f63
    class S3 hi
    class S2 mid
    class S1 lo
```

读图要点：

- 定级按最高风险项决定。一个场景只要满足一条 S3 条件，就是 S3。
- R 等级取工具清单的最大值，不取申报值。申报的比工具低时，按工具定级。
- "是否面向公众""是否影响资金、法律权益或人身安全""是否进入业务流程"三项，答"否"时各写一句依据。没有依据按"是"处理。批准人在批准前看到这三项和依据。
- 场景发生变化（例如新增一个写接口）时，必须重新定级。
- 用[使用场景定级与控制选取](../../../interactive/scenario-scoping.html)工具可以得到定级结果和候选控制清单。评审人按第 17 章第 3 节确认范围。

## 6. 本方案的边界

| 范围内 | 范围外 |
|---|---|
| 企业使用、开发、运营 AI 系统的安全控制 | AI 模型的算法安全研究（例如对抗样本的数学原理） |
| 与 AI 相关的数据保护和合规要求 | 通用的网络、主机、云安全基线（引用企业现有体系） |
| 用 AI 提升安全工作（第 14 章，第 22 至 29 章） | AI 伦理、公平性的完整治理（只覆盖与安全交叉的部分） |

> 💡 注意：本方案的分级体系（T0–T4、R0–R3、L1–L4、S1–S3、ML1–ML4）和 4+1 控制模型是**本方案的设计**，不是外部标准。与外部标准的对应关系见 [03 标准与合规](03-standards-compliance.md)。
