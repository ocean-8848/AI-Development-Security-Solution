# P01 治理、人员与业务产品

> 适用范围：本章介绍 K01、K02、K18、K19、K21、K22，共 6 个产品。
> 责任角色：安全负责人（主责）；业务负责人、财务、人力资源、法务（协同）
> 关联章节：[02 AI 安全治理](../chapters/02-ai-governance.md)、[04 员工使用 AI](../chapters/04-employee-ai-assistants.md)、[08 AI 业务决策](../chapters/08-ai-business-decisions.md)、[16 人员与意识](../chapters/16-people-awareness.md)、[P00 产品总览](P00-overview.md)

## 1. 什么时候使用

这一类产品管"人和决定"。它们回答四个问题：企业有哪些 AI，谁批准了它们，AI 的决定由谁负责，员工怎样识破伪造。

| 如果遇到 | 使用 |
|---|---|
| 不知道企业里有多少 AI | [K01 AI 资产与准入平台](#k01)、[K02 影子 AI 发现](#k02) |
| AI 参与信贷、退款、招聘等决定 | [K18 决策记录与质检平台](#k18) |
| 对外发布 AI 生成的内容 | [K19 内容标识](#k19) |
| 担心 AI 钓鱼和深度伪造付款 | [K21 反钓鱼与上报](#k21)、[K22 关键操作带外核验](#k22) |

> 🎯 打个比方：K01 像房产登记处，K22 像银行的大额转账回拨。类比的局限：房产登记后很少变化，AI 资产每次换模型或加工具都要重新评审。

## 2. 产品怎样协作

```mermaid
flowchart TB
    subgraph A["① 看清 · 有哪些 AI"]
        direction LR
        a1["K02 影子 AI 发现<br/>从日志找出未登记的服务"] --> a2["K01 资产与准入<br/>定级 · 批准 · 到期复审"]
    end
    subgraph B["② 管住决定 · AI 影响人和钱"]
        direction TB
        b1["K18 决策记录与质检<br/>先看证据，再看结论"]
        b2["K19 内容标识<br/>显式标识 · 带签名的隐式标识"]
    end
    subgraph C["③ 保护员工 · 识破伪造"]
        direction TB
        c1["K21 反钓鱼与上报"]
        c2["K22 带外核验<br/>✋ 回拨 · 双人复核"]
    end
    A ==>|"已批准的资产和等级"| B
    B ==>|"涉及付款和凭证的操作"| C
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#e3ebf9,stroke:#2f66c9
    style C fill:#fbead0,stroke:#b65f00
```

读图要点：

- K01 是全部产品的起点。身份（K12）和模型网关（K06）只承认它批准过的资产。
- K18 和 K22 都不相信"一个人看过了"。K18 要求先写自己的判断，K22 要求第二个人和另一条渠道。
- 局限：这些产品记录和强制流程，不能代替管理层的决定。委员会、政策和培训仍由人完成。

## 3. 产品介绍

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。

### <a id="k01"></a>K01 AI 资产与准入平台

**登记每个 AI 资产，计算等级，并按等级要求批准人。**

企业不知道自己有哪些 AI，也不知道谁批准了它们。没有登记的 AI 不会被评审，也没有人负责关停。

MVP 能做到：

- 从 YAML 卡片登记资产。S 等级由答案计算，不能手工填写；没有回答的问题按最坏情况处理。
- 指出不能直接通过的组合，例如"读取 T4 内容，又能执行 R2 操作，但没有接入策略网关"。
- 按等级要求批准人。责任人不能批准自己的资产。
- 风险接受写明控制编号、补偿措施和到期日。模型、工具、数据或开放范围变化后，资产回到评审状态。
- 其他产品只承认已批准的资产：没有批准就不能创建身份（K12），也不能调用模型（K06）。

```bash
uv run adss people add sec1 --name 安全评审人 --role security --phone 13800000000   # 先登记批准人
uv run adss asset add examples/agent-card.yaml     # 登记，显示等级、理由和缺口
uv run adss asset approve <编号> --by sec1          # 本人在终端输入口令
uv run adss asset due                              # 快到期的复审和风险接受
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 资产清单、S 等级定级、准入评审单（T01）、例外与风险接受、风险登记册、复审提醒 |
| 支持的控制 | [02](../chapters/02-ai-governance.md)：GOV-01、GOV-02、GOV-03、GOV-04、GOV-06、GOV-07、GOV-08、GOV-11、GOV-12；[04](../chapters/04-employee-ai-assistants.md)：USE-01；[05](../chapters/05-ai-assisted-development.md)：DEV-01；[06](../chapters/06-ai-applications-rag.md)：APP-01；[07](../chapters/07-agent-automation.md)：AGT-01；[08](../chapters/08-ai-business-decisions.md)：BIZ-01、BIZ-02、BIZ-06；[09](../chapters/09-model-security.md)：MDL-01、MDL-03；[15](../chapters/15-monitoring-detection-response.md)：DET-02；[20](../chapters/20-product-lifecycle.md)：PDL-01 |
| 设计参考 | AI 治理平台的生命周期状态 |
| 验证 | 自动化测试 |
| 局限 | 没有审批界面；人员目录在本机，不对接企业通讯录 |
| 生产选择 | 自研，或扩展现有 GRC / CMDB。示例：现有 GRC 平台 + 自研表单 |

### <a id="k02"></a>K02 影子 AI 发现

**从日志中找出未批准的 AI 服务和使用者。**

员工会自己选择 AI 工具。安全团队看不到这些工具时，数据已经离开企业。

MVP 能做到：

- 分析 Squid、dnsmasq 或 CSV 日志，统计 AI 服务、用户数和上传量。
- 把发现的服务与资产清单（K01）比对，分为已批准、未批准和未知。
- 输出未批准服务的域名清单，供网关阻断。
- 检查本机是否有 AI 工具的配置目录。它只看目录是否存在，不打开文件。

```bash
uv run adss shadow report <代理日志>                # 不给文件时，分析出站代理（K15）的记录
uv run adss shadow blocklist                       # 输出要阻断的域名
uv run adss shadow host                            # 本机的 AI 工具，只读
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 识别 AI 服务流量；与资产清单比对；按网址类别阻断；阻断页引导到批准工具 |
| 支持的控制 | [02](../chapters/02-ai-governance.md)：GOV-10、GOV-13；[04](../chapters/04-employee-ai-assistants.md)：USE-08、USE-12 |
| 设计参考 | CASB 的应用目录和日志导入 |
| 验证 | 自动化测试 |
| 局限 | 依赖代理日志；看不到手机和个人电脑；目录只有常见的 AI 服务 |
| 生产选择 | 采购 + 配置。示例：CASB / SWG 的 AI 应用目录（例如 Netskope、Zscaler、Microsoft Defender for Cloud Apps） |

### <a id="k18"></a>K18 决策记录与质检平台

**记录 AI 参与的每个决定，并让人的复核真正有效。**

AI 给出结论后，复核人常常只点"同意"。系统性错误出现时，企业也找不到受影响的人。

MVP 能做到：

- 按自主等级、置信度和金额上限决定：自动生效，或转人工。A2 场景一律先复核。
- 复核分三步：先看证据，再写自己的判断，最后才看 AI 结论。改变主意要写理由。
- 混入已知错误的案例，检验复核人是否在思考。
- 抽样质检、漂移监控（PSI）和分组比较。
- 按模型或提示版本找出全部决定。申诉由没有参与第一次复核的人处理。熔断后全部转人工。

```bash
uv run adss decision define examples/decision.yaml      # 定义场景。负责人先用 adss people add 登记
uv run adss decision pending                            # 等待复核的决定
uv run adss decision monitor <场景>                      # 漂移和分组差异
uv run adss decision stop <场景> --by <人员> --reason <原因>   # 熔断
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 记录每个 AI 决定的输入、版本、依据、复核人；复核界面；抽样质检；漂移监控；批量回溯 |
| 支持的控制 | [08](../chapters/08-ai-business-decisions.md)：BIZ-07、BIZ-08、BIZ-09、BIZ-10、BIZ-11、BIZ-12、BIZ-13、BIZ-14、BIZ-15；[12](../chapters/12-ai-output-security.md)：OUT-13 |
| 设计参考 | 模型监控库的漂移指标 |
| 验证 | 自动化测试 |
| 局限 | 没有图形界面；抽查比例固定；需要接入业务系统的复核页面 |
| 生产选择 | 自研 + 开源。示例：Evidently 等漂移监控库 |

### <a id="k19"></a>K19 内容标识

**为 AI 生成的内容加上看得见和机器可读的标识。**

对外发布的 AI 内容没有标识，会违反标识法规，也会让读者误解来源。

MVP 能做到：

- 为文本、Markdown、HTML、PNG 和 JPEG 加上显式标识。
- 写入带签名的隐式标识。内容被修改后，签名校验失败。
- 批量检查文件的标识是否存在、是否有效。

```bash
uv run adss label mark 原文.md 发布.md --producer <公司名称>
uv run adss label check 发布.md
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 对外 AI 生成内容的显式标识和隐式标识 |
| 支持的控制 | [03](../chapters/03-standards-compliance.md)：CMP-05；[12](../chapters/12-ai-output-security.md)：OUT-11 |
| 设计参考 | GB 45438-2025 的字段（公开说明）；C2PA 的签名思路 |
| 验证 | 自动化测试 |
| 局限 | 重新保存图片会丢失隐式标识；不支持音频和视频；没有核对 GB 45438 原文，合规结论由法务和检测机构给出 |
| 生产选择 | 自研或采购。示例：C2PA；按 CMP-05 适用的法规要求实现 |

### <a id="k21"></a>K21 反钓鱼与上报

**分析可疑邮件，管理上报，生成钓鱼演练。**

AI 让钓鱼邮件没有错别字，也让伪造身份更容易。员工需要一个简单的上报入口和及时的反馈。

MVP 能做到：

- 检查域名验证、相似域名、冒充公司人员、回复地址、链接真实地址和危险附件。
- 大模型只增加诱导特征的提示，不能降低规则的结论。
- 上报进入队列。同类邮件自动关联，处理结果反馈给上报人。
- 演练只生成邮件文件，不发送。报告只给总数，不列姓名。

```bash
uv run adss phish check samples/mail/fraud.eml --config examples/phish.yaml --llm off
uv run adss phish report 可疑.eml --config examples/phish.yaml --by <人员>
uv run adss phish metrics <演练编号>                # 上报率和点击率
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 邮件与即时通讯的钓鱼检测；一键上报入口与统计；钓鱼模拟演练（含 AI 生成内容） |
| 支持的控制 | [16](../chapters/16-people-awareness.md)：PPL-08、PPL-09、PPL-11 |
| 设计参考 | 邮件安全网关；NIST Phish Scale |
| 验证 | 自动化测试；真实模型 |
| 局限 | 不连接邮箱；不检查附件内容 |
| 生产选择 | 采购 + 配置。示例：邮件安全网关；钓鱼模拟平台 |

### <a id="k22"></a>K22 关键操作带外核验

**付款、改账户和重置凭证之前，用另一条渠道核实。**

深度伪造的声音和视频可以骗过一个人。只要一个人就能完成付款，损失就会发生。

MVP 能做到：

- 回拨号码来自通讯录或供应商主数据，不来自请求本身。
- 只有回拨结果为"已确认"，请求才继续；然后由第二个人批准。
- 放行时签发一次性凭据。执行系统用实际的金额和账户兑换，任何一项不同都会失败。
- 冻结一个请求时，同一收款方的其他请求也停止。

```bash
uv run adss verify contact <收款方> --phone <号码> --by <人员>
uv run adss verify callback <编号> --by <人员> --result confirmed
uv run adss verify approve <编号> --by <第二人>
uv run adss verify freeze <编号> --by <人员> --reason 疑似伪造
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 付款、变更收款账户、重置凭证与 MFA、导出 L3 数据前的回拨核验；系统强制双人复核；疑似深度伪造的快速冻结 |
| 支持的控制 | [16](../chapters/16-people-awareness.md)：PPL-04、PPL-05、PPL-10 |
| 设计参考 | FBI/IC3 的回拨建议 |
| 验证 | 自动化测试 |
| 局限 | 不识别伪造的语音和视频；需要资金系统在付款前兑换凭据 |
| 生产选择 | 配置 + 流程。示例：资金系统与 ERP 的复核配置；帮助台身份核验流程 |
