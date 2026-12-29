# P01 资产、人员与业务产品

> 适用范围：本章介绍 K01、K02、K18、K19、K21、K22，共 6 个产品。
> 责任角色：安全负责人（主责）；业务责任人、财务、人力资源、法务（协同）
> 关联章节：[02 AI 安全治理](../../solution/governance/02-ai-governance.md)、[04 员工使用 AI](../../solution/scenarios/04-employee-ai-assistants.md)、[08 AI 业务决策](../../solution/scenarios/08-ai-business-decisions.md)、[16 人员与意识](../../solution/security-domains/16-people-awareness.md)、[P00 产品总览](../overview/P00-overview.md)

## 1. 什么时候使用

这一类产品管"人和决定"。它们回答四个问题：企业有哪些 AI，谁批准了它们，AI 的决定由谁负责，员工怎样识破伪造。

| 如果遇到 | 使用 |
|---|---|
| 不知道企业里有多少 AI | [K01 AI 资产与准入平台](#k01)、[K02 影子 AI 发现](#k02) |
| AI 参与信贷、退款、招聘等决定 | [K18 AI 决策记录与质检](#k18) |
| 对外发布 AI 生成的内容 | [K19 AI 内容标识](#k19) |
| 担心 AI 钓鱼和深度伪造付款 | [K21 反钓鱼分析与上报](#k21)、[K22 高风险操作带外核验](#k22) |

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

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。"局限"说明这个 MVP 做不到什么；"引入的风险"和"实现难点"适用于这一类产品，也包括采购的产品。

### <a id="k01"></a>K01 AI 资产与准入平台

**登记每个 AI 资产，计算等级，并按等级要求批准人。**

企业不知道自己有哪些 AI，也不知道谁批准了它们。没有登记的 AI 不会被评审，也没有人负责关停。

MVP 能做到：

- 从 YAML 卡片登记资产。S 等级由答案计算，不能手工填写；没有回答的问题按最坏情况处理。
- 最高操作等级不能低报。卡片写了工具清单，或者 `policy_gateway` 写了策略文件的路径时，按其中工具的最高 R 等级定级，并写明原因。
- 是否公开、是否影响人或钱、是否进入业务流程，答"否"时要在 `reasons` 中写依据，没有依据按"是"定级。批准前显示这三项、依据和申报人。
- 使用本地 stdio MCP Server 的资产，没有写明隔离方式时不能批准，S1 也一样。策略文件用 `command` 启动 Server 时，按使用处理。
- 指出不能直接通过的组合，例如"读取 T4 内容，又能执行 R2 操作，但没有接入策略网关"。
- 按等级要求批准人。责任人不能批准自己的资产。
- 检查命令的结果可以记到资产上。最近一次检查有高危发现，或者卡片要求的检查（`required_checks`）没有结果时，不能批准。复测通过，或签齐风险接受后才能继续。
- 每次批准对应签字时的卡片、检查结果和用到的风险接受。需要几个人批准时，其中一项变化，先前的签字失效，这些人重新批准。
- 风险接受写明控制编号、理由、补偿措施和到期日，并按等级签字：S1 由业务责任人签，S2 由业务和安全两人签，S3 由管理员角色签。签齐才生效，准入批准不能代替。等级升高后，要按新等级补签。签字只覆盖当时的卡片或检查结果。换了模型，或者有了新的检查结果，要对新的内容再签一次。
- 同一次 CI 运行的同一份报告重复上报时，只记一次，签字继续有效。JSON 结果中有本次运行的编号，也可以用 `--build` 写明构建编号。编号不同，就是新的检查结果。报告中没有编号，也没有写 `--build` 时，内容相同就按同一次处理。
- 签字人被停用后，他的签字不再计入，风险接受随即失效，直到同一职责的在职人员重新签。没有批准齐的准入也只计入在职人员的批准。
- 调岗时按新角色判断。新角色仍然有权签的，签字继续有效；无权签的，签字立即不再计入。
- 两名责任人都要写。登记和变更时，空白的名字都不接受。
- 重复同步没有变化的卡片，不改变批准。只有 `description`、`notes`、`tags` 和 `links` 变化时，更新内容，批准继续有效。其他任何字段变化，资产都回到评审状态，包括模型、工具、数据、开放范围、责任人、供应商、止损手段和 `reasons`。卡片指向的策略文件内容变化，也算变化。事件写明变化了哪些字段。
- 用同一个判断回答"现在的批准还有效吗"，并给出原因：没有登记、没有批准、复审到期，或这次批准依赖的风险接受已到期。历史记录保留。缺口已经修复时，旧的风险接受到期不影响资产。
- 其他产品只承认批准仍然有效的资产：无效时不能创建身份（K12），也不能调用模型（K06）。`ai-asset-registry show …`、`ai-asset-registry list` 和控制台显示同一个结果。
- 卡片可以写供应商评估允许的最高数据等级（`vendor_max_data_level`，抄自 T03）。资产处理的数据高于它时不能批准，风险接受也不能覆盖。要处理更高等级，先重新评估供应商，再更新卡片；或者降低实际处理的数据等级。网关按两者中较低的等级放行。
- 供应商出事时查影响范围（`ai-asset-registry supplier-impact …`）。全部资产分成四组：受影响、名称相近、不知道、没有写到。没有填写，或写"待定""见合同"这类内容的，算不知道。派生的资产沿用来源中最差的结果。
- 查询时也比较资产名称和数据集的来源（`source`）。只有它们相符时，列为"名称相近"，由人核对。例如从代理商购买的"OpenAI API"，查询 OpenAI 时会列出。数据集的来源没有填写或看不懂时，算不知道，请人确认。
- 登记数据集（类型 `dataset`）：来源、使用权和截止日期、数据等级、SHA-256。来源或使用权没有写明时，不能批准。
- 模型在 `training_data` 中写明用了哪个数据集和训练时的摘要。数据集没有批准、已到期或摘要不一致时，模型不能批准，风险接受也不能覆盖。
- 模型的 `derived_from` 只能写模型。训练用的内容登记为数据集，写进 `training_data`，否则不能批准。
- 批准时沿 `derived_from` 和 `training_data` 逐级检查。上游有不能使用的数据集或知识库时，下游的模型、应用和 Agent 都不能批准。已经批准的资产，只在 `ai-asset-registry list` 中标出。
- 上游没有写训练数据，或者上游的模型、应用没有有效批准时，不拦截，只在批准人登录之前显示。
- 核对公网服务（`ai-asset-registry public-services …`）：读取 nuclei 或 httpx 的结果，与卡片中的 `endpoints` 比较。列出没有登记的、登记为内部的、没有回答是否公开的，以及批准已经无效的服务。它不扫描，也不保存结果。
- 用 `ai-asset-registry update …` 修改卡片，由申报人登录。名称和类型不能改。

```bash
uv run reviewer-directory add adm1 --name 管理员 --role admin --phone 13800000001                                          # 目录为空时，第一个人必须是 admin
uv run reviewer-directory add sec1 --name 安全评审人 --role security --phone 13800000000 --by adm1                         # 之后增加和停用人员都要管理员登录
uv run reviewer-directory add biz1 --name 业务部门负责人 --role business --phone 13800000002 --by adm1
uv run reviewer-directory reset-passphrase <人员> --by adm1                                                                # 忘了口令：另一名管理员办理，本人输入新口令
uv run reviewer-directory recover adm1                                                                                     # 第一个管理员忘了口令：用恢复码
uv run reviewer-directory change-role <人员> --role <新角色> --by adm1                                                      # 调岗。新角色无权批准的事项立即失效
uv run ai-asset-registry add examples/agent-card.yaml                                                                      # 登记，显示等级、理由和缺口。加 --by <申报人> 时本人登录
uv run configuration-checks deployment samples/deploy/good --format json > deploy.json                                     # 另外三项必需检查用同样的方法
uv run ai-asset-registry record-check <编号> deployment deploy.json                                                        # 没有通过时不能批准。CI 中加 --build <构建编号>
uv run ai-asset-registry approve <编号> --by sec1                                                                          # 本人在终端输入口令
uv run ai-asset-registry accept-risk <编号> --control AGT-07 --text <理由> --compensating <补偿控制> --days 30 --by biz1   # 写一条风险接受，签第一个名字
uv run ai-asset-registry sign-risk <风险接受编号> --by sec1                                                                # 第二个人看到内容后签字；内容变化后，用同一条命令重签
uv run ai-asset-registry update <编号> <字段文件> --by <申报人>                                                              # 只写要改的字段。有实质变化时回到评审
uv run ai-asset-registry supplier-impact <供应商> <别名>                                                                   # 全部资产都"没有写到"时才返回 0
uv run ai-asset-registry public-services <扫描结果>                                                                        # nuclei 用 -jsonl，httpx 用 -json
uv run ai-asset-registry due                                                                                               # 快到期的复审和风险接受
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 资产清单、S 等级定级、准入评审单（T01）、例外与风险接受、风险登记册、复审提醒 |
| 怎样起作用 | 记录、检查。前提：由 K06 和 K12 拒绝未批准的资产 |
| 完全做到的控制 | [GOV-01](../../solution/governance/02-ai-governance.md)、[GOV-02](../../solution/governance/02-ai-governance.md)、[GOV-03](../../solution/governance/02-ai-governance.md)、[GOV-07](../../solution/governance/02-ai-governance.md)、[APP-01](../../solution/scenarios/06-ai-applications-rag.md) |
| 部分做到的控制 | [GOV-06](../../solution/governance/02-ai-governance.md)：风险接受按等级签字，缺签不生效；准入按等级要求批准人。目录只有角色，分不出负责人和普通成员，也不核对业务部门；S1 准入任何在册人员都能批准，不核对技术责任人；不管理委员会和章程<br>[GOV-08](../../solution/governance/02-ai-governance.md)：风险接受写明补偿措施和到期日，到期失效，拒绝免除 S3 的 R3 人工确认；没有紧急上线的登记和补审期限<br>[GOV-11](../../solution/governance/02-ai-governance.md)：按等级计算复审日期，到期后批准失效；不记录上线，不统计紧急上线的比例；重复次数由 K16 的 UC-26 从导入的事件中统计<br>[GOV-04](../../solution/governance/02-ai-governance.md)：登记并批准模型和 SaaS，按供应商名称查出受影响的资产；供应商不是必填项，没有单独的供应商批准清单，自己不阻断清单外的服务<br>[GOV-12](../../solution/governance/02-ai-governance.md)：用 `ai-asset-registry update …` 变更后，重新定级并退回评审；不自动发现变更，不跟踪 10 天期限和事故<br>[DAT-11](../../solution/security-domains/10-data-security-privacy.md)：派生资产的数据等级不能低于来源；降级要写明理由和来源的业务责任人，模型还要附提取测试；能列出来源和下游，并在批准前检查各级来源写明的训练数据。没有写明的来源发现不了；批准人只写在卡片上，不单独签字；不记录处理步骤，不检查使用者能否查看全部训练数据<br>[USE-01](../../solution/scenarios/04-employee-ai-assistants.md)：列出工具和批准状态；列表没有最高数据等级，也不向员工发布<br>[DEV-01](../../solution/scenarios/05-ai-assisted-development.md)：登记和批准研发工具；不限制工具接入代码库，不跟踪安全更新，不核实访问仓库的设备<br>[AGT-01](../../solution/scenarios/07-agent-automation.md)：登记 Agent、责任人和等级，最高操作等级不低于卡片工具清单和策略文件中的最高 R 等级；不要求用途、工具清单和身份，两者都没有时只能用申报值，并在卡片上写明<br>[AGT-18](../../solution/scenarios/07-agent-automation.md)：没有写明隔离方式时不批准；不检查隔离是否真的生效<br>[BIZ-01](../../solution/scenarios/08-ai-business-decisions.md)：卡片可以写自主等级；不要求填写，也不按流程确定，不登记对外承诺（K18 的场景可以登记）<br>[BIZ-02](../../solution/scenarios/08-ai-business-decisions.md)：要求业务责任人；没有单独的决策责任人<br>[BIZ-06](../../solution/scenarios/08-ai-business-decisions.md)：拒绝批准 S3 不可逆的 A3；不填自主等级或接受风险就能通过<br>[MDL-01](../../solution/security-domains/09-model-security.md)：登记模型名称和责任人，可以写供应商；不要求提供方、版本、部署方式和场景，不与网关日志比对<br>[MDL-03](../../solution/security-domains/09-model-security.md)：卡片记录资产处理的最高数据等级和供应商允许的最高数据等级，K06 按较低的执行；供应商等级由人从 T03 抄写，不填时不检查，程序不读取问卷，也不核实重新评估是否真的做过<br>[MDL-07](../../solution/security-domains/09-model-security.md)：保留数据集的哈希，批准模型前检查写明的训练数据；不审查数据内容，不检测投毒，不核对模型实际用了哪些数据<br>[DAT-02](../../solution/security-domains/10-data-security-privacy.md)：批准数据集前，检查来源、使用权、等级和摘要有没有写明；不核对是否属实，没有单独的合法性基础一项，不做敏感数据扫描，也不强制要求扫描结果<br>[GOV-10](../../solution/governance/02-ai-governance.md)：把外部扫描的结果与资产清单比较；自己不发现影子 AI，不按月运行<br>[DET-02](../../solution/security-domains/15-monitoring-detection-response.md)：没有填写止损手段就不批准；不验证三种手段是否可用，不登记备份人员和他们的操作记录<br>[PDL-01](../../solution/lifecycle/20-product-lifecycle.md)：登记资产和最高数据等级；没有产研阶段和产出去向 |
| 设计参考 | AI 治理平台的生命周期状态 |
| 验证 | 自动化测试。供应商、数据集和公网服务只用自编数据测过，**没有**用真实的 nuclei 和 httpx 结果试过 |
| 局限 | 没有审批界面；人员目录在本机，不对接企业通讯录；依据是否属实由批准人判断；没有用 `--by` 登记时，申报人只是操作系统账号；日期都按 UTC 计算，北京时间早上 8 点换日，提示中同时写到期的 UTC 时间和剩余小时数；没有编号的外部报告，重复上报和内容相同的新一次检查分不出来；调回原来的角色后，没有到期的签字重新计入；用较早的版本批准、卡片写了策略文件的资产，升级后第一次同步时要重新评审一次；策略文件只在登记和变更时读取，之后修改文件要重新运行变更；技术事实触发的控制中，准入只检查 AGT-07、AGT-08 和 AGT-18；检查结果来自文件，运行编号不能重复用于不同的内容，但是程序不核实它是不是用这个版本的代码运行的，也不核实记录人；与被保护的 Agent 同一用户、同一台机器运行时，能直接改状态库的进程可以绕过批准，生产环境要用独立账号或独立主机部署；升级之前的签字没有记录签的是什么内容，只对已经批准的资产继续有效，再次批准时要重签；其余由[定级工具](../../../interactive/scenario-scoping.html)列出，人来核对；不区分正常上线和紧急上线，要由发布平台导出紧急上线的事件，UC-26 才能发现同一原因反复使用；供应商和子处理者由申报人填写，"没有写到"不等于没有受影响；从代理商购买，而资产名称、来源、供应商和子处理者中都没有写原厂时，找不到；产品名与厂商名不同时，查询要把产品名一起写上；名称碰巧相近，或者名称、来源超过 300 个字符时，也列为需要人核对；同一家的中文名、英文名和曾用名要一起写；数据集的摘要由申报人填写，程序不读取数据文件；没有写 `training_data` 的模型仍可以批准；上游重新训练或重新批准后，不提示下游用的是旧版本；公网服务只比较扫描过的地址，IP 地址和域名不会自动对应 |
| 引入的风险 | **清单成为攻击地图；登记变成走形式。** 清单写明每个 AI 的权限和缺口，泄露后就是攻击地图。审批太慢时，员工会绕过登记，影子 AI 反而增加。 |
| 实现难点 | **清单很快过期。** 资产变化比登记快：换模型、加工具都不经过登记表。SaaS 悄悄加入 AI 功能时，没有人会来登记。 |
| 降低方法 | 清单按 L3 管理。低风险资产自动通过。用 K02 的日志和 K12 的身份反查没有登记的资产 |
| 生产选择 | 自研，或扩展现有 GRC / CMDB。示例：现有 GRC 平台 + 自研表单 |

### <a id="k02"></a>K02 影子 AI 发现

**从日志和员工电脑中找出未批准的 AI 服务和组件，查出受影响的人和设备。**

员工会自己选择 AI 工具。安全团队看不到这些工具时，数据已经离开企业。

MVP 能做到：

- 分析 Squid、dnsmasq 或 CSV 日志，统计 AI 服务、用户数和上传量。
- 把发现的服务与资产清单（K01）比对，分为已批准、未批准和未知。
- 输出未批准服务的域名清单，供网关阻断。
- 把目录不认识的域名单独列出，按上传量排序。公司自己的域名用 `--known` 排除。
- 在员工电脑上定时采集：插件、Skill、MCP、npm 全局包、Homebrew 包，以及 VS Code、Cursor 和 Windsurf 的插件。每项写明名称、版本、安装时间和依据。目录类组件另有内容指纹。
- 企业已有 Fleet 时，导入它导出的 JSON 文件，查 AI 工具、Chrome 类浏览器扩展和编辑器插件，包括 Windows 电脑。查询语句在 `tools/examples/fleetdm-queries.sql`。工具不连接 Fleet。被截断或不完整的文件不接受。
- 同时采集模型请求地址、有没有提供商密钥、公司编码规范有没有安装。密钥只记变量名，项目目录只记哈希。
- 报告 `.npmrc`、`.pypirc`、`.netrc`、Git 和 Docker 等位置有没有保存明文凭证。只写类型、位置和主机名，不写值。
- 中心服务接收上报并保存历史，已经卸载的也能查到。每台设备用自己的凭证签名，重放和过期的报告被拒绝。
- 给出包名和版本，或者内容指纹，列出人、设备、安装时间、是否还在。没有上报的设备单独列为"未知"。没有找到时仍要由人看，并写明读了哪些位置、没有读哪些位置。结果可以输出为 JSON 或 CSV，交给工单系统。
- 只有报告写明"这个位置读完了"，里面没有的组件才算"没有再读到"。它只说明原来的位置，不说明整台设备。空清单、格式不对的条目和没有写到的位置都算"这次没有读到"，这台设备列为"不能确定"。
- 默认不显示人名和设备编号。命令行加 `--names --by <人员>`，由安全人员登录后查看。读取令牌写明范围：覆盖率统计、受影响名单、是否含人名。每次查询写入审计日志：谁查的、查什么、有没有人名。
- 查询条件可以是包名、精确版本、npm 和 PyPI 的版本范围，浏览器扩展和编辑器插件的编号，或者内容指纹。版本写成 `latest` 或不能比较的设备，列为"不能确定"。
- MCP 的启动命令中有不认识的选项，而且因此看不出安装的是哪个包时，采集器上报可能的软件包，查询时列为"不确定"。看不出是哪个包，或者命令太长没有读取时，按配置中的服务名称上报。查询某个包时，这台设备列为"未知"，不说设备上没有。
- 从一条通报开始一次处置，经结果出口通知每个人，再跟踪每台设备：已通知、已确认收到、原来的位置没有再读到、已检查其他位置、相关凭证已更换。"没有再读到"只由采集器的完整上报决定，人不能填。这以后由人检查设备的其他位置并记录，处置才能完成。没有配置出口时输出清单，并写明没有送出。
- 设备用登记令牌或批量登记口令换取自己的凭证。中心核对序列号在设备总表中，并且以前没有登记过。
- 按版本统计采集器。分开列出从未上报、凭证失效、采集器报错和长期读不全，最后一种产生告警（UC-45）。没有登记过的采集器列为"来源未确认"，它的上报不能证明原来的位置已经没有这个组件。一个采集器都没有登记时，全部上报都是这样，命令会写出怎样登记。
- 登记设备、停用设备凭证、导入设备总数和生成读取令牌，都要管理员登录。每天更新设备总数可以用任务身份：管理员签发，只能运行这一条命令，有期限。
- 编码规范是不是最新，由中心服务与批准的哈希比较，不看电脑自己的说法。
- 从 Jamf Pro 的 API 或 CSV 读取设备总数，计算覆盖率，列出多久没有上报。
- 给出 Jamf Pro 的下发示例：定时策略、扩展属性和 LaunchDaemon，见仓库的 `tools/deploy/workstation/jamf/README.md`。
- 把设备上的配置与网关的使用记录对账。读取自研网关的记录和导入的 LiteLLM 记录。记录中有对不上人员的假名时，写"不能确定"，不写"没有使用"。结果进入检测规则 UC-33 至 UC-35。
- 预留 `/v1/telemetry` 接口，接收编码 Agent 的遥测和 Hook 事件。只保存固定的几个字段，会话文字、提示词和工具输出一律丢弃并计数。每一批要写编号（`batch`）和发送时间（`sent`）：发送时间相差 10 分钟以上时拒绝，编号重复时只存一次。7 天以前的事件不保存，只计数。现在只存储，没有查询。
- 检查本机是否有 AI 工具的配置目录。它只看目录是否存在，不打开文件。

```bash
uv run endpoint-inventory report <代理日志>                             # 不给文件时，分析出站代理（K15）的记录
uv run endpoint-inventory blocklist                                     # 输出要阻断的域名
uv run endpoint-inventory collector-package --out endpoint-collector.pyz       # 生成采集器，由 MDM 下发
uv run endpoint-inventory approved-collector endpoint-collector.pyz --by <管理员>   # 下发之前登记；没有登记时，全部上报的来源都未确认
uv run endpoint-inventory enroll <设备编号> --person <人员> --server https://<中心服务> --out <目录> --by <管理员>
uv run endpoint-inventory serve --host 0.0.0.0 --tls-cert <证书> --tls-key <私钥>
uv run endpoint-inventory expected-devices --jamf https://<公司>.jamfcloud.com --by <管理员>   # 其他 MDM：导出 CSV，写文件名
uv run endpoint-inventory approved-standard <规范目录> --by <管理员>         # 批准一个版本的编码规范
uv run endpoint-inventory affected npm:postmark-mcp@1.0.16                 # 有没有、几台；不显示人名
uv run endpoint-inventory affected npm:postmark-mcp@1.0.16 --names --by <安全人员> --format csv > 处置清单.csv
uv run endpoint-inventory removal start "npm:postmark-mcp@>=1.0.0 <1.0.17" --by <安全人员>   # 开始一次处置
uv run endpoint-inventory removal notify <处置编号> --by <安全人员>            # 通知每个人
uv run endpoint-inventory removal show <处置编号>                           # 看进度
uv run endpoint-inventory removal mark <处置编号> places-checked <设备编号> --by <安全人员>   # 已由人检查这台设备的其他位置
uv run endpoint-inventory fleet <范围文件> --fleetdm <Fleet 导出的文件> --observed <导出时间>   # 导入 Fleet 的结果，例子见 tools/examples/fleetdm-scope.json
uv run endpoint-inventory enrollment-batch issue <名称> --uses 500 --by <管理员>   # 批量登记口令，由 MDM 下发
uv run endpoint-inventory reader <名称> --scope coverage --by <管理员>       # 给仪表盘的读取令牌
uv run endpoint-inventory coverage --alert                              # 多久没有上报、覆盖率
uv run endpoint-inventory reconcile --gateway https://ai-gw.example.com --alert
uv run endpoint-inventory host                                          # 只查配置痕迹
ADSS_HOME="$HOME/.adss-mac" uv run endpoint-inventory local --console   # macOS：保存盘点并启动本地控制台
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 识别 AI 服务流量；与资产清单比对；按网址类别阻断；阻断页引导到批准工具 |
| 怎样起作用 | 检查、生成。前提：由代理或 DNS 提供日志，由网关执行阻断 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [USE-08](../../solution/scenarios/04-employee-ai-assistants.md)：输出未批准的域名；不执行阻断，也没有阻断页<br>[USE-12](../../solution/scenarios/04-employee-ai-assistants.md)：汇总代理、DNS 和 CSV 日志；盘点终端上的本地模型运行工具；不读取费用报销记录，不找模型文件<br>[GOV-10](../../solution/governance/02-ai-governance.md)：从代理、DNS、CSV 和出站日志中发现影子 AI，并与资产清单比对；由人运行命令，没有每月自动运行，也不检查某个月有没有做<br>[SCM-18](../../solution/security-domains/11-ai-supply-chain.md)：按终端上报和 Fleet 的导出结果，查出装有某个组件的设备，列出不能确定的设备和没有读的位置；通知每个人，按新的完整上报判断原来的位置还有没有，并记录其他位置有没有检查、凭证有没有更换；不能证明一台设备上完全没有，不自己移除组件，不推送撤销，不定位服务器，不轮换凭证，不核实凭证是不是真的更换了 |
| 设计参考 | CASB 的应用目录和日志导入 |
| 验证 | 自动化测试；**没有在真实的 MDM 和 Fleet 上验证** |
| 局限 | 日志部分依赖代理；看不到手机和个人电脑。目录约 80 个常见服务，来自公开资料，没有逐条核实，要每月更新。采集器支持 macOS，也有 Linux 的目录表，不支持 Windows；需要 Python 3.11；没有在真实的 Jamf、真实的 Ubuntu 和 Debian、root 权限下验证。Fleet 的导入只用按官方文档自造的文件测试，没有连接过真实的 Fleet，也没有用过真实的 Windows 电脑的结果；导出的文件可能含有启动参数中的密钥，导入后要删除。批量登记口令在有效期内可以被人用来冒充另一台在册、还没有登记的设备，因为序列号由设备自己说。根本的办法是用 MDM 签发的设备证书证明身份：配置中留了 `client_certificate` 的位置，还没有实现。设备签名只证明持有凭证，不证明采集器没有被换掉；采集器的哈希由它自己报告，设备的管理员可以伪造。采集器不读浏览器扩展，要用 Fleet 的结果。MCP 的启动命令按 [K03](../supply-chain/P03-supply-chain.md#k03) 的规则和上限读取；`--password` 这类选项后面的词，少数情况下会当作包名上报。编辑器插件和 npm、Homebrew 包没有内容指纹；不采集项目的依赖锁文件和 `.env`；每个用户最多看 200 个项目，超过时这个位置算没有读完。明文凭证只按固定的文件位置和格式识别，其他位置和环境变量中的凭证看不到。组件的指纹不含 `.git`；其中有会执行的 Hook 或配置时只作标记。采集器不以 root 运行时，读不到其他账号，这些账号列为"不能确定"。结果出口只给出数量，不给出每一条的状态，所以有别的结果没有送达时，通知也算没有送达。出口送到以后，程序不知道本人有没有看到。遥测只检查字段的格式，设备把会话文字编码后放进工具名等字段时，看不出来。对账中只要有一个对不上的假名，没有记录的人就都是"不能确定"；要减少这种情况，先把网关的使用者登记为设备的使用人。Qwen、Windsurf 等客户端的配置位置需要核实。安装时间多数取自文件时间，可以被改写。设备的管理员能停用或伪造自己设备的上报。历史没有自动清理 |
| 引入的风险 | **记录员工的上网行为，涉及隐私。** 产品集中保存"谁在什么时间访问了什么"和"谁的电脑上装了什么"。超出安全用途时，它会变成员工监控。误判会让正常使用者被追责。 |
| 实现难点 | **加密流量和个人设备看不到。** 新服务每天出现，目录总是落后。SaaS 内嵌的 AI 与原服务同一个域名。手机热点和个人电脑不经过公司网络。 |
| 降低方法 | 启用前告知员工（USE-17）。报告默认只显示部门和服务，需要时再查个人。把发现当作需求信号，不当作处罚依据 |
| 生产选择 | 采购 + 配置。示例：CASB / SWG 的 AI 应用目录（例如 Netskope、Zscaler、Microsoft Defender for Cloud Apps） |

### <a id="k18"></a>K18 AI 决策记录与质检

**记录 AI 参与的每个决定，并让人的复核真正有效。**

AI 给出结论后，复核人常常只点"同意"。系统性错误出现时，企业也找不到受影响的人。

MVP 能做到：

- 登记和修改决策场景要求本人登录。
- 按自主等级、置信度和金额上限决定：自动生效，或转人工。A2 场景一律先复核。
- 结论缺失、不在允许范围、没有依据或置信度无效时，一律转人工，并写进决策记录和审计日志。业务程序解析模型输出失败时，用空结论提交，走同一条路。
- 复核分三步：先看证据，再写自己的判断，最后才看 AI 结论。改变主意要写理由。复核人停用后，他没有完成的复核不能再提交；离职核销（K12）作废这一步，由另一人从证据开始。
- 混入已知错误的案例，检验复核人是否在思考。
- 抽样质检、漂移监控（PSI）和分组比较。
- 场景可以登记对外承诺的人工复核方式（`review_promise`）。承诺每笔复核后生效时，拒绝使用 A3，并能列出没有生效前复核记录的决定；事后抽样的记录不算。
- 每条决策记录都有模型、供应商、提示版本、知识源版本、当时的阈值、复核信息和生效时间。知识源写成"文档编号@版本"，没有用到时写"无"；缺少任何一项版本时拒绝提交。
- 按模型、提示或知识源版本找出全部决定。检索结果来自摘要、整理稿或长期记忆时，知识源也包括它们的原文版本，所以原文下线后仍能找到这些决定。旧记录没有知识源版本，或者写明"来源未知"时，单独列出，不当作没有受影响。
- 比较同一篇文档换版本前后的结论，变化明显时产生事件（UC-22）。
- 申诉由没有参与第一次复核的人处理。熔断后全部转人工。

```bash
uv run decision-review define examples/decision.yaml             # 定义场景。负责人先用 reviewer-directory add … 登记
uv run decision-review pending                                   # 等待复核的决定
uv run decision-review monitor <场景>                            # 漂移和分组差异
uv run decision-review promise <场景>                            # 对外承诺与复核记录是否一致；不一致或没有登记时退出码为 1
uv run decision-review trace <场景> --knowledge <文档@版本>      # 用过这个版本的全部决定
uv run decision-review stop <场景> --by <人员> --reason <原因>   # 熔断
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 记录每个 AI 决定的输入、版本、依据、复核人；复核界面；抽样质检；漂移监控；批量回溯 |
| 怎样起作用 | 记录、检查。前提：业务系统调用函数，并按返回的路由执行 |
| 完全做到的控制 | [BIZ-09](../../solution/scenarios/08-ai-business-decisions.md)、[BIZ-10](../../solution/scenarios/08-ai-business-decisions.md)、[OUT-13](../../solution/security-domains/12-ai-output-security.md) |
| 部分做到的控制 | [BIZ-01](../../solution/scenarios/08-ai-business-decisions.md)：场景必须写自主等级，可以登记对外承诺，承诺逐笔复核时拒绝 A3；不按流程确定等级，不登记承诺的出处，不核对合同和对外说明<br>[BIZ-12](../../solution/scenarios/08-ai-business-decisions.md)：按 A2 2%、A3 5% 抽取已生效的决定，向上取整，并列出违反逐笔复核承诺的决定；承诺由人登记，不读取合同和产品说明，不跟踪更正期限；由人运行命令，没有每月自动运行，也不检查某个月有没有抽查<br>[BIZ-07](../../solution/scenarios/08-ai-business-decisions.md)：检查依据和置信度，低于阈值转人工；置信度由调用方提供，不检查它是否来自模型之外<br>[BIZ-08](../../solution/scenarios/08-ai-business-decisions.md)：校验结论范围和数值上下限；不校验对外文本中的承诺<br>[OUT-03](../../solution/security-domains/12-ai-output-security.md)：结论缺失、不在允许范围、没有依据或置信度无效时转人工并留下记录；不解析模型的原始输出，不检查模式，只管提交给它的业务决定<br>[BIZ-13](../../solution/scenarios/08-ai-business-decisions.md)：监控输入、输出分布和群体差异；准确率不取自抽样，下降不告警<br>[BIZ-14](../../solution/scenarios/08-ai-business-decisions.md)：有申诉记录和换人复核函数；没有命令、界面和对外渠道<br>[BIZ-15](../../solution/scenarios/08-ai-business-decisions.md)：按模型、提示或知识源版本列出全部决定；不跟踪纠正，不回写业务系统<br>[BIZ-11](../../solution/scenarios/08-ai-business-decisions.md)：保存每个决定的模型、提示和知识源版本，没有用到知识源时写"无"；没有保留期设置，不检查记录是否保存够时间 |
| 设计参考 | 模型监控库的漂移指标 |
| 验证 | 自动化测试 |
| 局限 | 没有图形界面；抽查比例固定；需要接入业务系统的复核页面。输入按原样存进本机数据库，不按数据等级只存哈希，也不加密；L3/L4 数据按第 10 章处理要由部署方补上；知识源版本由调用方提交，只检查格式，不核对它是否真的送进了模型；换版本前后的比较要求两边各有 30 条以上的决定，只说明同时发生，不说明原因 |
| 引入的风险 | **复核人成为替 AI 担责的人。** 记录中有个人信息和决定理由，属于 L3 或 L4 数据。有了"已复核"的记录，企业可能更放心地扩大自动化，错误反而放大。 |
| 实现难点 | **真正的独立判断难以度量。** 正确答案往往数月后才出现，例如坏账和离职。分组公平性需要敏感属性，而收集这些属性本身受限制。复核量大时，人会跟随 AI 的结论。 |
| 降低方法 | 限制每人每天的复核量。混入已知答案的案例。保留申诉和熔断，不把复核率当作质量指标 |
| 生产选择 | 自研 + 开源。示例：Evidently 等漂移监控库 |

### <a id="k19"></a>K19 AI 内容标识

**为 AI 生成的内容加上看得见和机器可读的标识。**

对外发布的 AI 内容没有标识，会违反标识法规，也会让读者误解来源。

MVP 能做到：

- 为文本、Markdown、HTML、PNG 和 JPEG 加上显式标识。
- 写入带签名的隐式标识。内容被修改后，签名校验失败。
- 批量检查文件的标识是否存在、是否有效。

```bash
uv run content-labeling mark 原文.md 发布.md --producer <公司名称>
uv run content-labeling check 发布.md
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 对外 AI 生成内容的显式标识和隐式标识 |
| 怎样起作用 | 生成、检查。前提：由发布系统在最后一步调用；由法务核对标准 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [CMP-05](../../solution/governance/03-standards-compliance.md)：标识文本、网页和图片；不支持音视频，txt 没有隐式标识 |
| 设计参考 | GB 45438-2025 的字段（公开说明）；C2PA 的签名思路 |
| 验证 | 自动化测试 |
| 局限 | 重新保存图片会丢失隐式标识；不支持音频和视频；没有核对 GB 45438 原文，合规结论由法务和检测机构给出 |
| 引入的风险 | **有标识被误解为内容真实。** 读者会把"没有标识"理解为"真人制作"。签名密钥泄露后，别人能以公司名义签发内容。 |
| 实现难点 | **标识很容易丢失。** 截图、转码和平台压缩会去掉隐式标识。文本几乎没有可靠的水印。各平台读取的字段不同。 |
| 降低方法 | 标识只说明来源，不说明真假，在说明中写清楚。签名密钥放进 K11 或硬件。在发布系统的最后一步加标识 |
| 生产选择 | 自研或采购。示例：C2PA；按 CMP-05 适用的法规要求实现 |

### <a id="k21"></a>K21 反钓鱼分析与上报

**分析可疑邮件，管理上报，生成钓鱼演练。**

AI 让钓鱼邮件没有错别字，也让伪造身份更容易。员工需要一个简单的上报入口和及时的反馈。

MVP 能做到：

- 检查域名验证、相似域名、冒充公司人员、回复地址、链接真实地址和危险附件。
- 大模型只增加诱导特征的提示，不能降低规则的结论。
- 上报进入队列。同类邮件自动关联，处理结果反馈给上报人。
- 演练要求本人登录，只生成邮件文件，不发送。报告只给总数，不列姓名。

```bash
uv run phishing-response check samples/mail/fraud.eml --config examples/phish.yaml --llm off
uv run phishing-response report 可疑.eml --config examples/phish.yaml --by <人员>
uv run phishing-response metrics <演练编号>                # 上报率和点击率
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 邮件与即时通讯的钓鱼检测；一键上报入口与统计；钓鱼模拟演练（含 AI 生成内容） |
| 怎样起作用 | 检查、记录。前提：由邮件系统发送演练邮件，并提供上报按钮 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [PPL-08](../../solution/security-domains/16-people-awareness.md)：生成邮件演练文件并统计上报；不发送，没有语音或视频演练<br>[PPL-09](../../solution/security-domains/16-people-awareness.md)：用命令上报，统计演练的上报率和时长；没有邮件和聊天客户端入口<br>[PPL-11](../../solution/security-domains/16-people-awareness.md)：感谢上报的员工，统计不列姓名；没有即时补训 |
| 设计参考 | 邮件安全网关；NIST Phish Scale |
| 验证 | 自动化测试；真实模型 |
| 局限 | 不连接邮箱；不检查附件内容 |
| 引入的风险 | **接触全部可疑邮件；演练伤害信任。** 分析邮件的模型本身会读到攻击者写的内容，可能被注入。演练设计不当时，员工会觉得被欺骗，以后不再上报。 |
| 实现难点 | **AI 写的邮件没有语言破绽。** 单看文字已经分不出真假，只能依靠发件域、关系和流程异常。正常的营销邮件与钓鱼的特征相似，误报高。 |
| 降低方法 | 模型只能提高风险，不能把邮件判为安全。演练不用薪酬和裁员做诱饵。考核上报率，不考核点击率 |
| 生产选择 | 采购 + 配置。示例：邮件安全网关；钓鱼模拟平台 |

### <a id="k22"></a>K22 高风险操作带外核验

**付款、改账户和重置凭证之前，用另一条渠道核实。**

深度伪造的声音和视频可以骗过一个人。只要一个人就能完成付款，损失就会发生。

MVP 能做到：

- 回拨号码来自通讯录或供应商主数据，不来自请求本身。供应商号码由财务或安全人员提出，另一人确认；更换号码在 24 小时冷静期后才生效。通讯录只有登录的管理员能增加和停用人员。
- 只有回拨结果为"已确认"，请求才继续；然后由第二个人批准。放行之前，做回拨的人或批准人停用时，他的核验和批准不再计入，由另一人重做。
- 放行时签发一次性凭据，15 分钟内有效。执行系统用实际的金额和账户兑换，任何一项不同都会失败。发起、放行、冻结都要本人在终端登录；放行人必须有批准这类请求的角色，并且不是请求人。
- 冻结一个请求时，同一收款方的其他请求也停止。只有财务、安全人员或参与这个请求的人可以冻结。

**Agent 共享预算（离线演示）**。用 `uv run action-verification budget --help` 查看子命令。使用同一 ADSS_HOME 下的人员、已批准 Agent 和测试商户。所有命令要求本人登录。仅使用虚构账户和整数最小计量单位。

| 步骤 | 操作与证据 |
|---|---|
| grant | 财务指定 Agent、商户、账户、单位、累计上限、单笔上限和到期时间（Unix 秒）。返回授权号 |
| reserve | 按授权号、业务编号、总金额、来源等级预占。使用 K12 受众 adss-spend、范围 spend:request 的令牌。按 K07 默认 R3 矩阵拒绝 T3、T4。返回 K22 请求号 |
| 人工核验 | 沿用下方回拨、复核和放行流程。核对申请人与最终账户、金额、单位和业务编号 |
| submit | 财务输入一次性凭据和代理令牌。再次核对授权后，仅将账本订单记为在途。K22 的凭据已核销不代表资金已结算 |
| reconcile | 财务凭独立回执登记 settled 或 failed。只有确认未扣款、无后续义务才登记失败。交付后另记 delivered。结果未知时保留在途 |
| revoke 与 report | 财务撤销授权，取消未提交预占，保留在途。报告显示账面余额与订单状态。过期后预占不自动释放，可撤销清理 |

局限：只做本地演练。输入来源由调用方声明，对账回执由财务录入，不自动验证其真实性。一个授权只绑定一个 Agent 的多个任务。没有远端结算、链上签名、多币种换算或交易敞口计算。不能用于生产付款。

```bash
uv run action-verification contact <收款方> --phone <号码> --by <人员>   # 提出号码
uv run action-verification confirm-contact <变更编号> --by <另一人>      # 确认；更换号码 24 小时后生效
uv run action-verification callback <编号> --by <人员> --result confirmed
uv run action-verification approve <编号> --by <第二人>
uv run action-verification release <编号> --by <有权批准的人>
uv run action-verification freeze <编号> --by <人员> --reason 疑似伪造
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 付款、变更收款账户、重置凭证与 MFA、导出 L3 数据前的回拨核验；系统强制双人复核；疑似深度伪造的快速冻结 |
| 怎样起作用 | 拦截、记录。前提：付款、ERP 和身份系统在执行前核销放行凭证 |
| 完全做到的控制 | [PPL-04](../../solution/security-domains/16-people-awareness.md)、[PPL-05](../../solution/security-domains/16-people-awareness.md) |
| 部分做到的控制 | [PPL-10](../../solution/security-domains/16-people-awareness.md)：冻结未执行的付款和收款方；没有联系银行、保全证据、报警和计时<br>[IAM-08](../../solution/security-domains/13-identity-access-secrets.md)：请求人和做回拨的人不能批准，每次批准都要本人重新输入口令，停用的人员不能批准，付款等请求先按登记的号码回拨；口令不是多因素认证，不读取账号的冻结和风险标记，不检查会话是否分开<br>[AGT-13](../../solution/scenarios/07-agent-automation.md)：每个请求单独批准，批准前显示全部字段，放行凭据绑定这些字段，改动后失效；不要求审批人确认摘要，只管四类请求 |
| 设计参考 | FBI/IC3 的回拨建议 |
| 验证 | 自动化测试 |
| 局限 | 不识别伪造的语音和视频；需要资金系统在付款前兑换凭据；人员目录和供应商号码在本机，与 Agent 同一用户运行时，能直接改数据库的进程可以绕过这些检查，生产环境要对接企业通讯录和供应商主数据系统；冻结后没有解冻命令；收款方按名称比较时只保留字母和数字并忽略大小写和全半角，名称只差标点的两个供应商会被当作同一个（冻结和冷静期都按偏严处理），生产环境用供应商编号；本版本之前单人登记的供应商号码仍然有效，需要复核 |
| 引入的风险 | **核验流程被当作新的诱导点。** 核验渠道的联系方式被改后，骗子会通过核验。员工也会因为"系统核验过"而放松判断。 |
| 实现难点 | **紧急业务会要求例外。** 每次核验都增加几分钟。老板催促时，人会跳过。供应商的可信号码没有统一来源，变更频繁。 |
| 降低方法 | 联系方式变更走两人复核，并有冷静期。例外要有记录和事后检查。付款系统没有凭据就不能付款 |
| 生产选择 | 配置 + 流程。示例：资金系统与 ERP 的复核配置；帮助台身份核验流程 |
