# P06 观测与响应产品

> 适用范围：本章介绍 K16、K17，共 2 个产品。
> 责任角色：安全运营（主责）；AI 平台团队、值班工程师（协同）
> 关联章节：[13 身份、权限与密钥](../chapters/13-identity-access-secrets.md)、[15 监控与响应](../chapters/15-monitoring-detection-response.md)、[P00 产品总览](P00-overview.md)

## 1. 什么时候使用

这一类产品在事后工作。全部产品把事件写进同一份日志。K16 从中找出攻击，K17 停止攻击涉及的对象，控制台显示当前状态。

| 如果遇到 | 使用 |
|---|---|
| AI 系统有日志，但没有人看 | [K16 AI 遥测与 SIEM 检测](#k16) |
| 确认事件后，需要在几分钟内停下来 | [K17 止损编排](#k17) |

> 🎯 打个比方：K16 是烟雾报警器，K17 是写好步骤的消防预案。类比的局限：火灾很明显，AI 外泄看起来像正常调用，所以要关联多条事件。

## 2. 产品怎样协作

```mermaid
flowchart TB
    subgraph A["① 事件 · 全部产品写入"]
        direction TB
        a1["📜 统一事件格式"]
        a2["📜 哈希链<br/>修改可被发现"]
    end
    subgraph B["② 检测 · K16"]
        direction LR
        b1["匹配 · 计数 · 序列<br/>突增 · 新值 · 中断"] --> b2["🚨 告警<br/>证据 · 建议的剧本"] --> b3["分诊<br/>取证 · 判断 · 反驳"] --> b4["✋ 人决定<br/>一小类可自动关闭"]
    end
    subgraph C["③ 响应 · K17"]
        direction LR
        c1["显示计划"] --> c2["✋ 安全人员执行"] --> c3["停用 Agent · 身份 · 密钥<br/>模型 · 组件 · 知识源"] --> c4["人工步骤<br/>调查后复原"]
    end
    A ==>|"按时间窗口关联"| B
    B ==>|"告警编号"| C
    style A fill:#f8edcc,stroke:#b38300
    style B fill:#e3ebf9,stroke:#2f66c9
    style C fill:#fbead0,stroke:#b65f00
```

读图要点：

- 止损不需要 Agent 配合。K17 在网关、身份和密钥库三个地方同时停用它。
- 分诊只能关闭告警或者交给人，不能执行止损。
- 日志中断也会告警（UC-12）。攻击者关闭日志时，不会变成"没有告警"。
- 局限：能改写状态目录的人，可以重写整份日志。生产环境要把事件实时发送到另一个系统。

## 3. 产品介绍

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。"局限"说明这个 MVP 做不到什么；"引入的风险"和"实现难点"适用于这一类产品，也包括采购的产品。

### <a id="k16"></a>K16 AI 遥测与 SIEM 检测

**把全部产品的事件关联起来，找出攻击和异常。**

单条日志看不出攻击。"读取客户数据"和"连接新域名"各自正常，连在一起就是外泄。

MVP 能做到：

- 22 条检测规则，对应 [15 章](../chapters/15-monitoring-detection-response.md)的 UC-01 至 UC-22。
- 支持匹配、计数、去重计数、有序序列、突增、新值和日志中断。
- 告警带证据和建议的剧本。重复运行不产生重复告警。
- 一个事件涉及几个组件时，每个组件一条告警，各自处置（UC-05）。一个任务涉及几个 Agent 时也是这样（UC-18）。
- 四条规则读取业务系统或调度平台导出的事件，缺少关键字段时也告警：
  - `task_effect`（UC-18）：`task`、`agent`、`authorized_risk`、`effect_risk`。
  - `output_check`（UC-19）：`app`、`result`（通过时为 `ok`）、`action`（`auto`、`stop`、`retry`、`review`）。
  - `object_access`（UC-20）：`customer`、`owner`、`authz`（`allow`、`deny`）、`returned`、`delegation`（有委托时填写）。编号先脱敏。
  - `automation_run`（UC-21）：`task`、`agent`、`owner_active`（责任人在职时为 `true`）、`exception`（有例外时填写编号）。
- UC-21 也读取 K12 的拒绝记录：负责人离职后，身份仍在申请令牌，或任务仍要运行。UC-22 读取 K18 比较知识源版本的结果。
- 导入外部事件。按 OpenTelemetry GenAI 约定导出。
- 事件写入哈希链，修改任何一条都能被发现。
- 关闭以后，同一对象又有新事件时，告警重新打开。
- 止损步骤失败，或人工步骤没有做完时，告警不算已处置。控制台继续把它计入"未处理告警"。
- 告警分诊：代码收集五类证据，一个模型判断，另一个上下文反驳，代码决定能不能关闭。现有四类告警的处理指南：新外部域名（UC-06）、大量检索（UC-07）、连续拒绝（UC-08）、登录失败（UC-16）。其他告警交给人。
- 每类告警从影子开始，再到建议、自动关闭。升级需要安全人员操作和回放证明。更换模型、提示或指南后，回到影子。

```bash
uv run adss siem run                                # 运行检测规则
uv run adss siem alerts
uv run adss siem show <告警编号>
uv run adss siem ingest <外部事件.jsonl>
uv run adss siem otel
uv run adss siem close <告警编号> --by <人员> --note <说明> --verdict benign
uv run adss triage replay samples/triage/cases.yaml   # 测量漏报和误报，需要模型端点
uv run adss triage run <告警编号>                     # 分诊一条告警
uv run adss triage sample                             # 本周要抽查的告警
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 统一遥测字段；会话与输入来源关联；必选检测用例；采集完整性监控；用量突增告警 |
| 怎样起作用 | 检查、记录。前提：定时运行；由人或 K17 处置告警 |
| 完全做到的控制 | [AUD-25](../chapters/14-ai-assisted-security-audit.md) |
| 部分做到的控制 | [APP-16](../chapters/06-ai-applications-rag.md)：检测拒绝突增和 Agent 用量突增；缺外链、系统提示等信号<br>[AGT-21](../chapters/07-agent-automation.md)：检测工具变化、拒绝突增和读后外发；不检测预算接近上限<br>[OUT-15](../chapters/12-ai-output-security.md)：只检测输出中的密钥；不检测外链突增、长编码、长参数和系统提示<br>[IAM-22](../chapters/13-identity-access-secrets.md)：把对账差异变成告警；对账由 K11 完成<br>[DET-04](../chapters/15-monitoring-detection-response.md)：统一导出模型和工具调用；不导出人工确认，它也缺会话和用户；没有任务编号和委托关系<br>[DET-05](../chapters/15-monitoring-detection-response.md)：网关的模型和工具调用带这三个字段；确认、出站和导入事件可以缺<br>[DET-09](../chapters/15-monitoring-detection-response.md)：哈希链能发现中间的修改；删除末尾记录或重算整条链发现不了<br>[DET-10](../chapters/15-monitoring-detection-response.md)：每条必选用例都有规则，自动测试用模拟事件逐条触发；不检查企业环境中每条用例的数据源有没有数据，也不生成逐项对照表<br>[DET-11](../chapters/15-monitoring-detection-response.md)：按产品组件比较日志量；不按单个 AI 系统，日均不足 10 条不查<br>[DET-12](../chapters/15-monitoring-detection-response.md)：按 Agent 检测令牌突增；不按用户检测，也不计算费用 |
| 设计参考 | Sigma 关联规则；Elastic 和 Databricks 公开的分诊做法（[24 章](../chapters/24-ai-for-soc.md)第 2 节） |
| 验证 | 自动化测试；分诊用真实模型回放 35 个自编案例，结果见 [P08](P08-verification.md) |
| 局限 | 批处理，不是实时；审计日志在本机，只靠哈希链，能写文件的人可以截断尾部或重算整条链，生产环境要实时送到只追加的远端存储；突增和新值规则需要历史数据；UC-18 至 UC-20 的事件，以及 UC-21 的 `automation_run`，要由编排平台、调度平台和业务系统提供，本产品的组件不产生它们，也不能核实其中的等级和所有者写得对不对；`siem ingest` 只接受规则在 `external` 中列出的事件名（目前是 UC-11 的 `inference_access`、UC-13 的 `canary_used`、UC-18 至 UC-20 的三个事件和 UC-21 的 `automation_run`），其他事件名整个文件拒绝；导入的事件只参与列出它的规则和日志中断检测，不进入其他规则和它们的基线；生产环境把规则和字段迁移到 SIEM。分诊只看本产品的日志，没有威胁情报、终端数据和工单系统；随附的案例太少，不能解锁自动关闭 |
| 引入的风险 | **日志成为最敏感的数据集。** 提示、回答和工具参数集中保存，其中有密钥和个人信息。攻击者能把指令写进日志，诱导负责分析的 AI。告警过多时，没有人看。**分诊会错误地关闭真实攻击**，两个模型也会犯同样的错误。分析员看到建议后，会跟随建议。 |
| 实现难点 | **没有"正常的 AI 行为"可以对照。** 各产品的字段不同，缺少统一的会话编号就不能关联。AI 攻击由许多正常动作组成，单条看不出问题。SaaS AI 常常不提供详细日志。分诊缺少有标签的真实攻击：0 次漏报也需要 73 个攻击案例，才能说明漏报率低于 5%。 |
| 降低方法 | 默认只保存摘要和哈希。日志访问另外授权并记录。分析日志的模型没有写权限。每条规则写明预期告警量。分诊按 AUD-25：涉及 L3 数据或 R2 操作的告警直接交给人；影子阶段不显示结论；每周抽查 |
| 生产选择 | 采购 + 开源规范。示例：SIEM；OpenTelemetry GenAI 语义约定 |

### <a id="k17"></a>K17 止损编排

**按剧本止损，先显示计划，再由有权限的人执行。**

事故中最先要做的是停下来。临时查找命令会浪费时间，也会漏掉一条凭证。

MVP 能做到：

- 按告警生成计划，显示每一步和它的对象。
- 9 个剧本：停止 Agent、停止任务、密钥泄露、模型密钥在网关之外使用、停止一个用户的检索、下架组件、移除没有登记的组件、停用模型、下线知识源。
- 每个剧本写明哪些步骤是必要止损动作。至少要有一步，否则不加载。全部必要步骤完成后，处置才记为已止损，并记录用时。保存快照不算止损。调查步骤可以留到以后。
- 仓库中没有的组件不能由程序撤销，改为人工步骤，不显示为已撤销。
- 先保存取证快照。一步失败时，其余步骤继续执行。
- 不能撤销的动作留给人完成，并写进清单。调查后可以按相反顺序复原。
- 失败的步骤和人工步骤由安全人员逐项确认，写明做了什么。全部步骤完成后，告警才变成已处置；已止损而调查没有做完时，告警仍然打开。

```bash
uv run adss respond plan <告警编号>                  # 只显示步骤
uv run adss respond run <告警编号> --by <安全人员>
uv run adss respond done <处置编号> <步骤号> --by <安全人员> --note <做了什么，怎样确认生效>
uv run adss respond undo <处置编号> --by <安全人员>
```

`run`、`start` 和 `done` 的退出码：0 必要止损动作全部完成，1 还有必要止损动作没有完成，或有步骤失败，需要人处理。退出码为 0 时，调查步骤仍然可能没有做完。

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 一键执行：吊销令牌、禁用插件、下架组件、Kill Switch、下线索引、回滚模型 |
| 怎样起作用 | 拦截、记录。前提：K06、K07 和 K15 在路径上；由人在提供方吊销密钥 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [DET-16](../chapters/15-monitoring-detection-response.md)：自动停止 Agent、吊销令牌、撤销仓库中的组件、停用模型和知识源，必要步骤没有完成就不算止损；用户会话、设备上的组件、调度任务和提供方的密钥由人处理并填写回执，程序不核实是否生效，也不强制先止损再调查<br>[APP-17](../chapters/06-ai-applications-rag.md)：由安全人员启动下线剧本；没有告警自动触发<br>[MDL-18](../chapters/09-model-security.md)：停用模型并可撤销停用；回滚到旧版本是人工步骤<br>[DAT-15](../chapters/10-data-security-privacy.md)：由安全人员启动下线剧本；不评估影响，不跟踪通知时限<br>[SCM-18](../chapters/11-ai-supply-chain.md)：从内部仓库撤销并统计安装数；设备清理和凭证轮换由人工完成<br>[IAM-14](../chapters/13-identity-access-secrets.md)：一次吊销令牌并停用密钥库条目；不在提供方吊销 API Key<br>[IAM-15](../chapters/13-identity-access-secrets.md)：先停用库中的密钥并列出调查步骤；不在提供方吊销<br>[AUD-24](../chapters/14-ai-assisted-security-audit.md)：停止 Agent、断开代理连接并吊销令牌；没有测试后的清理步骤<br>[DET-02](../chapters/15-monitoring-detection-response.md)：提供吊销、停用和停止动作；没有上线前的可用性检查<br>[DET-15](../chapters/15-monitoring-detection-response.md)：停止 Agent 并保存相关日志；不保存会话上下文，不撤销操作和恢复数据 |
| 设计参考 | CACAO；SOAR 的逐步审批 |
| 验证 | 自动化测试 |
| 局限 | UC-09、UC-11、UC-12、UC-15、UC-16、UC-19、UC-20 和 UC-22 的告警没有建议的剧本，由人按第 15 章处理；只能停用 ADSS 管理的对象；人工步骤是否真的生效由人确认，程序只记录说明；不会吊销外部平台的密钥；生产环境用 SOAR 对接各平台接口 |
| 引入的风险 | **误止损造成业务中断；自己被用来拒绝服务。** 止损工具能停用全部 AI，权限极高。攻击者可以伪造告警，让它停掉正常业务。 |
| 实现难点 | **不知道停掉一个对象会影响谁。** 依赖关系不完整，停一个身份可能停掉多个应用。外部平台的吊销接口不统一，部分只能人工完成。Agent 已经做出的操作不能全部撤回。 |
| 降低方法 | 先显示计划和影响。自动动作只限可恢复的操作。停止开关不自动到期。每季度演练一次（建议值） |
| 生产选择 | 采购 SOAR + 自研剧本。示例：SOAR 平台 + T02 事件响应手册 |

### 控制台

**在一个只读页面上查看全部产品的状态。**

控制台只监听本机，需要令牌，并检查 Host 请求头。它没有批准和处置按钮：这些动作只能由本人在终端完成，Agent 没有入口。

```bash
uv run adss console
```
