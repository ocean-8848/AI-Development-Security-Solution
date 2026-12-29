# P02 产研流程产品

> 适用范围：本章介绍 K24、K25、K23、K20，共 4 个产品。
> 责任角色：研发效能团队（主责）；产品经理、应用安全、测试（协同）
> 关联章节：[05 AI 辅助研发](../../solution/scenarios/05-ai-assisted-development.md)、[12 AI 输出安全](../../solution/security-domains/12-ai-output-security.md)、[14 AI 辅助安全审计](../../solution/security-domains/14-ai-assisted-security-audit.md)、[20 产研全流程安全](../../solution/lifecycle/20-product-lifecycle.md)、[P00 产品总览](../overview/P00-overview.md)

## 1. 什么时候使用

这一类产品放在需求到合并之间。它们检查 AI 产出和带 AI 的设计，并把需要人判断的地方指出来。

| 如果遇到 | 使用 |
|---|---|
| 需求中有 AI 功能，不知道风险多大 | [K24 需求与设计安全评审](#k24) |
| 用 AI 生成了一个原型，准备给客户试用 | [K25 原型与生成应用检查](#k25) |
| Agent 提交了很多代码变更 | [K23 AI 变更安全闸门](#k23) |
| 想用大模型做代码安全审计 | [K20 AI 代码审计工作台](#k20) |
| 员工写完代码不看安全问题，要在合并请求上自动审计 | [K20 AI 代码审计工作台](#k20) 的 `development-review merge-request` |

> 🎯 打个比方：K23 像机场的行李重量和申报检查，K20 像开箱检查。类比的局限：行李不会配合检查员改变自己，Agent 会为了通过检查而修改测试。

## 2. 产品怎样协作

```mermaid
flowchart TB
    subgraph A["① 需求和设计"]
        direction TB
        a1["K24 设计评审助手<br/>事实 → 规则 → 等级和缺口"]
    end
    subgraph B["② 原型"]
        direction TB
        b1["K25 原型检查<br/>行级权限 · 前端密钥 · 登录检查"]
    end
    subgraph C["③ 编码和评审"]
        direction TB
        c1["K23 变更闸门<br/>标注 · 测试 · 依赖 · 批准人"]
        c2["K20 审计工作台<br/>合并请求自动审计 · 人工签字"]
    end
    A ==>|"资产卡片草稿交给 K01"| B
    B ==>|"没有开放的数据库和密钥"| C
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#f8edcc,stroke:#b38300
    style C fill:#e3ebf9,stroke:#2f66c9
```

读图要点：

- 每一层都有出口检查。前一层的证据交给后一层，例如设计评审生成的资产卡片。
- K23 检查"谁改了什么、谁批准"，K20 检查"代码有没有漏洞"。两者不能互相代替。
- 局限：检查结果是线索，不是结论。业务逻辑是否正确由人判断。

## 3. 产品介绍

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。"局限"说明这个 MVP 做不到什么；"引入的风险"和"实现难点"适用于这一类产品，也包括采购的产品。

### <a id="k24"></a>K24 需求与设计安全评审

**从需求文档提取事实，用固定规则找出安全缺口。**

需求阶段改一句话，上线后要改一个系统。多数需求文档不写滥用场景和失败后果。

MVP 能做到：

- 模型只提取输入、操作、数据和逐字引文。风险由规则计算，同样的事实得到同样的结论。
- 从文档提取服务对象（内部、合作方、公众）和是否进入业务流程。文档没有写明时标为"待确认"，按风险较高的答案计算。答案是"否"时，要有文档中的原文作依据，没有也按"待确认"处理。
- 计算 S 等级，规则和 K01 相同。资产卡片使用同一组事实，登记后得到相同的等级。指出"T4 输入可以触发 R3 操作，没有人工确认"等组合。
- 列出缺少的内容：滥用场景、失败后果、人工兜底和数据清单。
- 生成资产卡片草稿，交给 K01 登记。
- 文档先脱敏。命中受限代码指纹的文档不发送给模型。

```bash
uv run development-review design samples/docs/prd-risky.md --facts --card 资产卡片.yaml
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 从需求文档提取输入、操作和数据；计算 S 等级；列出缺少的安全设计；生成资产卡片 |
| 怎样起作用 | 检查、生成。前提：由评审人核对事实，由发布流程按结果放行 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [GOV-03](../../solution/governance/02-ai-governance.md)：建议等级并生成资产卡片草稿；不登记，不阻止上线<br>[PDL-02](../../solution/lifecycle/20-product-lifecycle.md)：分析前脱敏号码，S2 以上检查保留时间；不脱敏姓名，L3 内容仍会发送<br>[PDL-04](../../solution/lifecycle/20-product-lifecycle.md)：S2 以上检查滥用、失败处理和人工兜底；不检查数据清单<br>[PDL-05](../../solution/lifecycle/20-product-lifecycle.md)：按矩阵标出高风险组合；不生成威胁模型 |
| 设计参考 | STRIDE 类威胁建模工具 |
| 验证 | 自动化测试；真实模型：有缺口的需求判为 S3，完整的需求没有缺口 |
| 局限 | 没有写进文档的功能看不到；上线前要比对实际权限 |
| 引入的风险 | **"评审通过"被当作安全结论。** 需求文档会发送给模型，其中有未公开的产品计划。团队可能为了通过而删掉敏感描述。 |
| 实现难点 | **看不到文档没有写的内容。** 风险常在文档之外：隐含的权限、复用的服务、后来加的功能。同一份文档，模型每次提取的事实不完全相同。 |
| 降低方法 | 规则决定等级，模型只提取带引文的事实。没有回答的问题按最坏情况处理。上线前用实际权限核对（K26） |
| 生产选择 | 自研 + 开源。示例：STRIDE-GPT、Threat Composer |

### <a id="k25"></a>K25 原型与生成应用检查

**在原型接触真实用户之前，检查最常见的开放错误。**

AI 生成的应用能运行，但是经常没有权限检查。数据库和密钥对所有访问者开放。

MVP 能做到：

- 检查表是否启用行级安全，以及策略是否对所有人放行。
- 找出打包进浏览器的密钥，以及从浏览器直接调用模型的代码。
- 找出没有登录检查的写接口、公开的存储桶和由客户端决定的角色。
- 指出直接连接生产数据库的原型。
- 用安全编码规范检查同一批文件：把模型回答交给 Shell 或 SQL、关闭证书校验、代码中的真实密钥，不通过；`eval`、`exec` 和直接输出 HTML，转人工。

```bash
uv run development-review prototype samples/proto/bad    # 应该得到发现
uv run development-review prototype samples/proto/good   # 应该通过
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查行级权限、前端密钥、服务端鉴权、公开存储和生产连接 |
| 怎样起作用 | 检查。前提：由发布流程按退出码阻止上线 |
| 完全做到的控制 | [PDL-07](../../solution/lifecycle/20-product-lifecycle.md) |
| 部分做到的控制 | [OUT-03](../../solution/security-domains/12-ai-output-security.md)：找出直接输出 HTML 和拼接 SQL 的代码；不校验模型输出<br>[IAM-17](../../solution/security-domains/13-identity-access-secrets.md)：查浏览器中的密钥和无登录检查的接口；不查用户限额和临时令牌<br>[PDL-06](../../solution/lifecycle/20-product-lifecycle.md)：找出直连生产库的连接串；不设到期日 |
| 设计参考 | 生成式应用的公开事件 |
| 验证 | 自动化测试 |
| 局限 | 静态检查；线上配置可能与文件不同。只认识单行中已知的危险调用，不跟踪数据从哪里来：分几行拼好再执行的内容看不到 |
| 引入的风险 | **检查报告给原型一个"可以上线"的假象。** 检查通过的原型会被直接当作正式产品使用。报告列出可利用的弱点，需要限制访问。 |
| 实现难点 | **生成应用的技术栈变化快。** 托管平台的数据库规则在线上修改，文件中看不到。业务越权要理解业务，静态检查判断不了。 |
| 降低方法 | 报告写明"只检查了常见的开放错误"。原型默认只对公司内部开放。转正式产品时重新评审 |
| 生产选择 | 自研规则 + 开源引擎。示例：Semgrep 自定义规则、平台自带的安全检查 |

### <a id="k23"></a>K23 AI 变更安全闸门

**检查 AI 参与的代码变更，指出需要第二个人看的地方。**

Agent 提交代码很快。它会删除失败的测试，引入不存在的依赖，也会修改约束自己的文件。

MVP 能做到：

- 检查 AI 参与标注和负责人。Agent 不能替人签署。
- 拒绝发起人或作者批准自己的变更。作者、提交者、发起人和批准人按邮箱本地部分归一后比较，`alice`、`Alice <alice@corp.com>` 和 `alice+1@corp.com` 算同一个人。
- 找出删除测试、断言减少和永远成立的断言。注释和字符串中的断言不计数，`assert 1 == 1`、`assert x == x` 算永远成立。
- 测试文件也检查危险代码（如反弹 Shell），因为 CI 会运行它们。`adss:allow-secret` 等关闭检查的注释本身会被标出，也不能让密钥逃过本闸门。
- 列出新增依赖。加上 `--online` 时，查询包是否存在和首次发布时间。
- 标出对 CI 配置、Agent 规则文件和配置等控制文件的修改。识别清单与 K03 共用，不含 README。超过 1,000 行的变更一律标出，不依赖 AI 标注。
- 接入受保护分支：流水线模板 `tools/deploy/pipelines/gitlab/gitlab-change-checks.yml` 在合并请求的目标是受保护分支时运行本闸门，不通过时任务失败。

```bash
uv run development-review changes main HEAD --repo <仓库> --requester <发起人> --approver <批准人> --online
```

在编码 Agent 中评审漏洞时，使用 `secure-review` Skill。它先运行本闸门，再由 Agent 查找和反驳，最后由程序核对引文和覆盖。见 [25 章](../../solution/ai-for-security/25-ai-for-code-security.md) 3.3。

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查 AI 参与标注、独立批准、测试弱化、新增依赖、控制文件修改和变更大小 |
| 怎样起作用 | 检查。前提：由 CI 按退出码阻止合并，由平台提供批准人 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [PDL-10](../../solution/lifecycle/20-product-lifecycle.md)：所有变更都检查批准人是否是作者、提交者或发起人（按邮箱本地部分和别名归一），并标出超过 1,000 行的变更；身份来自 Git 记录和调用参数，不核对代码平台的账号，换一个邮箱本地部分就认不出是同一人；是否有 AI 参与只能从可以省略的标注得知<br>[DEV-14](../../solution/scenarios/05-ai-assisted-development.md)：要求另一个批准人，拒绝机器人账号；只认有标注的变更<br>[SCM-10](../../solution/security-domains/11-ai-supply-chain.md)：联网时查包是否存在和首发满 30 天；不查版本满 7 天<br>[OUT-08](../../solution/security-domains/12-ai-output-security.md)：联网查新增依赖包是否存在；不验证函数和接口<br>[PDL-09](../../solution/lifecycle/20-product-lifecycle.md)：识别标注，拒绝 Agent 作者；不要求标注，也不检查模型名<br>[PDL-11](../../solution/lifecycle/20-product-lifecycle.md)：找出删除、跳过和弱化的测试；没有单独审批的步骤<br>[PDL-13](../../solution/lifecycle/20-product-lifecycle.md)：标出三类控制文件的修改；不执行 R3 审批<br>[CLD-06](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：标出自动执行配置的修改；不让未评审的仓库用受限模式打开 |
| 设计参考 | 代码平台对 Agent PR 的限制；Linux 内核的标注格式 |
| 验证 | 自动化测试 |
| 局限 | 不检查依赖的版本年龄；发起人和批准人要由代码平台提供，不能由提交者自己填写；同一人用两个不相关的邮箱提交和批准时认不出来；恒真断言只识别单行的 Python 和 `expect(x).toBe(x)` 形式，多行断言和其他语言的写法认不出 |
| 引入的风险 | **闸门拖慢交付，团队学会绕过。** 误报过多时，团队会批量豁免。闸门在 CI 中运行，有仓库权限，失守后影响全部仓库。 |
| 实现难点 | **分不清哪些代码来自 AI。** AI 生成代码没有可靠的识别方法，提交标记可以去掉。代码量增长快于评审人数，评审质量下降。 |
| 降低方法 | 不区分来源，按改动的风险决定评审强度。闸门只有读权限。统计豁免率，超过 10%（建议值）就调整规则 |
| 生产选择 | 自研 + 代码平台配置。示例：分支保护、代码所有者、依赖审查 |

### <a id="k20"></a>K20 AI 代码审计工作台

**多个模型审计同一份代码，人确认，再签字。**

单个模型会漏报，也会编造漏洞。没有人工确认的 AI 审计报告不能作为发布依据。

MVP 能做到：

- 两个以上模型独立分析。发现必须带逐字引文；引文不在文件中时，丢弃并计数。
- 源代码外发前先脱敏。可以只允许已批准处理 L3 数据的模型。
- 每个发现由人确认或驳回。高危发现需要 PoC 证明。全部处理后才能签字。
- 有模型被限流或失败，发现缺少位置、漏洞类型、触发条件或引文，或有文件因为含 L4 内容没有送审时，审计标为"不完整"，不能签字。重新运行，或由签字人以外的一个人写明说明并接受缺口。接受后报告仍然标为"不完整"。接受缺口的人在签字之前离职时，由另一人重新接受。
- 用植入漏洞的基准代码测量召回率和精确率。
- 审计一个合并请求的改动。先运行安全编码规范、密钥和变更闸门的规则，再由两个模型阅读，另一个模型反驳。报告写明规范的版本和来源；没有配置公司规范时，写明用的是示例。
- 加载公司自己的审计 Skill。它只增加发现，由人判断。`merge-request prompt` 打印服务端模型用的提示，员工在本机用同一份。
- 对照需求找偏离。需求来自合并请求的描述、关联的工单和描述中写明的设计文档。需求不能减少检查。没有需求时，报告写"未做偏离分析"。
- 给每条发现写建议的负责人：先查目标分支的 CODEOWNERS，再用合并请求的作者，最后用资产的技术负责人。
- 把结果送到公司的系统：文件、签名的 Webhook 或工单接口。接收端停止时，审计照常结束，恢复后补送。复查时不再发现，才标为关闭。地址只来自管理员的配置文件，默认不发往本机、内网和云的元数据地址。
- 检查"必须接却没有接"的服务。Python 用语法树确认调用的是公司的模块；同名的本地函数、注释和不会执行的代码不算。不能证明时转人工。
- 审计没有完成时，分开写三种原因：模型不可用、没有设置模型、改动本身读不完。三种都不显示为通过。
- 模型返回 429、超时或服务器错误时，自动等待后重试，重试和总时间都有上限。改动大时分批送审，列出没有读完的文件。
- 审计没有完成时能不能合并，由管理员按项目的风险等级写在策略文件中。默认不能合并，因为没有审计的漏洞合并后已经在目标分支。普通风险的项目可以写成：规则检查通过就合并，同时登记待补审并告警（UC-46）。改动本身读不完时，一律按高风险处理，不能合并。
- 模型恢复后，服务自动重跑等待的审计，不用重新推送。补审发现问题时开一张保密工单并告警（UC-47）。**那时改动可能已经合并**，要用新的合并请求修复。
- 急需合并时，安全人员补审后用 `accept-gaps` 放行。必须修复的问题不能这样放行。
- `--no-ai` 的标题是"只做了规则检查，没有做模型审计"，退出码是 1。它在门禁中不算完成审计。
- 发现很多时，同一规则的发现合成一条讨论，最多 20 条讨论。汇总评论列出全部发现的编号和位置；一条评论写不下时，写明用 `show` 看完整报告。重复运行不重复发讨论。
- 开发者不同意一条发现时，在合并请求中回复"异议 编号：理由"。它登记为安全团队的待办，时限 3 天（建议值），超时告警（UC-49）。答复之前合并请求的状态不变。异议成立时，只对这个合并请求中的这条发现有效。
- 记录每个仓库用的是哪个版本的规范。
- 把结果写回 GitLab：一条持续更新的报告、代码行上的讨论、提交状态。重复运行不会重复评论。
- 三种运行方式：员工本机、流水线任务、由 Webhook 触发的集中服务。集中服务校验签名，去重，失败时重试，并补查漏掉的合并请求。
- 两种模式：旁路提醒（默认）不影响合并；门禁阻断高危问题。
- 为整个群组一次添加 Webhook；门禁模式同时打开合并检查。默认只显示要改什么；撤销时只恢复自己改过的设置。修改和撤销都由安全人员或管理员登录后办理。

```bash
uv run development-review code run <代码目录> --model 模型1 --model 模型2
uv run development-review code judge <发现编号> confirm --by <人员> --note <说明> --proof <PoC>
uv run development-review code accept-gaps <审计编号> --by <签字人以外的人员> --note <人工补审的记录或接受的理由>   # 只在审计不完整时需要
uv run development-review code sign <审计编号> --by <人员>
uv run development-review code bench samples/audit                                                                  # 测量模型，需要模型端点
uv run development-review merge-request run main --repo <仓库> --out <报告目录>                                     # 本机或流水线；--no-ai 只用规则，退出码是 1
uv run development-review merge-request run main --repo <仓库> --requirement <需求文件> --skill skills/business-logic-audit
uv run development-review merge-request prompt                                                                     # 员工的 Agent 用的提示
uv run development-review merge-request publish <报告目录>/report.json --gitlab <地址> --project <项目编号> --mr <合并请求编号>
uv run development-review merge-request serve --gitlab <地址> --group <群组编号>                                    # 集中服务；加 --policy <策略文件> 按项目风险决定
uv run development-review merge-request follow-ups                                                                 # 等待补审的合并请求
uv run development-review merge-request objections                                                                 # 等待答复的异议
uv run development-review merge-request answer-objection <异议编号> accept --by <安全人员> --note <依据>           # 不成立时写 reject
uv run development-review merge-request show <审计编号>                                                            # 完整报告
uv run development-review merge-request accept-gaps <审计编号> --gitlab <地址> --project <项目编号> --by <安全人员> --note <怎样补审的>
uv run development-review merge-request setup --gitlab <地址> --group <群组编号> --hook <服务地址>/gitlab/webhook   # 加 --apply --by <人员> 才修改
```

三种方式怎样选、GitLab 怎样设置，见 [25 章](../../solution/ai-for-security/25-ai-for-code-security.md) 3.9 节。变量和部署步骤见 `tools/packages/development-review/README.md`。

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 审计任务编排；多模型交叉分析；结构化发现；人工验证与签字；精确率与召回率度量 |
| 怎样起作用 | 检查、记录。前提：由人验证和签字，发布流程读取结论 |
| 完全做到的控制 | [AUD-04](../../solution/security-domains/14-ai-assisted-security-audit.md)、[AUD-05](../../solution/security-domains/14-ai-assisted-security-audit.md)、[AUD-06](../../solution/security-domains/14-ai-assisted-security-audit.md)、[AUD-07](../../solution/security-domains/14-ai-assisted-security-audit.md)、[AUD-09](../../solution/security-domains/14-ai-assisted-security-audit.md)、[AUD-10](../../solution/security-domains/14-ai-assisted-security-audit.md)、[AUD-12](../../solution/security-domains/14-ai-assisted-security-audit.md) |
| 部分做到的控制 | [AUD-01](../../solution/security-domains/14-ai-assisted-security-audit.md)：加参数后只用获准处理 L3 的模型；默认不检查<br>[AUD-02](../../solution/security-domains/14-ai-assisted-security-audit.md)：代码外发前脱敏密钥和号码；不去除没有登记的个人信息和用自己的话复述的内容<br>[AUD-13](../../solution/security-domains/14-ai-assisted-security-audit.md)：基准给出精确率和召回率；不按任务类型，不统计节省时间<br>[AUD-17](../../solution/security-domains/14-ai-assisted-security-audit.md)：列出已查、跳过和不支持的文件，有审计项没有完成时标为不完整并逐条列出；没有覆盖率、运行次数和停止理由<br>[OUT-07](../../solution/security-domains/12-ai-output-security.md)：每个合并请求触发规则和密钥扫描，报告写回 GitLab；默认只提醒，门禁模式才阻断；规则少，不能代替专业的静态扫描工具，Webhook 丢失时有缺口<br>[PDL-14](../../solution/lifecycle/20-product-lifecycle.md)：不运行合并请求中的代码，模型没有工具和令牌；集中服务的进程自己持有写权限的令牌；不检查代码平台是否把 AI 评审计入批准数 |
| 设计参考 | AIxCC 的"发现 + 证明" |
| 验证 | 自动化测试；真实模型：单个模型精确率 88.9%，两个模型都发现时 100%（8 个植入缺陷）。合并请求审计用模拟的 GitLab 接口和真实的 Git 传输测试，**没有连接真实的 GitLab** |
| 局限 | "必须接却没有接"的检查中，Python 只看一个文件，证明有调用，不证明用了返回值，也不证明每条路径都经过它；其他语言只匹配文字，同名的函数也会算数。门禁模式下没有配置模型时，全部合并请求都是"没有完成"。待补审、策略和异议只有集中服务支持；流水线方式总是用默认策略，也不会自动重跑。补审晚于合并，中间的时间里漏洞可能已经发布。自动重试和补审用本机的模拟模型和模拟 GitLab 测试，评论事件、解决讨论和保密工单**没有在真实的 GitLab 上验证**。旁路提醒模式不写状态，只在报告中写明没有完成。`accept-gaps` 只在审计服务所在的机器上运行，按代码平台的用户名判断是不是作者，用户名和人员代号不同时看不出来。偏离分析和审计 Skill 用模拟的模型测试，**检出率没有用真实模型测量**。没有代码级的威胁建模，留到以后；设计阶段的威胁建模见 [K24](#k24)。没有连接真实的工单系统和 Kafka。复查只在文件改动后关闭 AI 的发现。建单的应答丢失时，可能有两张相同的工单。合并请求审计只看改动和前后 30 行，每次取回完整的仓库历史，没有测试来自派生仓库的合并请求。工作台只把模型失败、限流和 L4 文件算作没有完成；不支持的文件类型和跳过的目录只列出，不阻止签字，由签字人判断。旧版本运行的审计没有完成记录，要重新运行才能签字。工作台按文件分批送审，找不到跨批次和跨服务的缺陷；基准代码很短，真实代码库的结果会低得多 |
| 引入的风险 | **幻觉发现消耗人力；无发现被当作安全。** 工具集中了源代码和未修复漏洞，是 L3 数据。代码注释能诱导模型跳过漏洞。确认速度跟不上时，人会草率签字。 |
| 实现难点 | **召回率在真实代码上测不出来。** 同一份代码，每次运行的结果不同。跨文件、跨服务和业务逻辑的漏洞难以发现。多模型取交集会丢掉真漏洞，取并集会增加误报。 |
| 降低方法 | 先用程序核对引文，再由人复现。报告写明没有检查的部分（AUD-17）。用植入漏洞测召回率。方法见 [P10](../risks/P10-risks-challenges.md) 第 3 节 |
| 生产选择 | 自研 + 采购 SAST。示例：Semgrep、CodeQL + K06 + K14 |
