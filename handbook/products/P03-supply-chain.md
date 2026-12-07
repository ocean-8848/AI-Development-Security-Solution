# P03 供应链产品

> 适用范围：本章介绍 K03、K04、K28、K05，共 4 个产品。
> 责任角色：AI 平台团队（主责）；应用安全、研发效能（协同）
> 关联章节：[09 模型安全](../chapters/09-model-security.md)、[11 AI 供应链](../chapters/11-ai-supply-chain.md)、[21 云端研发、部署与外部 AI](../chapters/21-cloud-deployment-external-ai.md)、[P00 产品总览](P00-overview.md)

## 1. 什么时候使用

这一类产品管"外来的东西"：Skill、MCP、模型文件、外部 Agent 和模型本身。它们决定什么可以进入企业，也负责在出事后撤回。

| 如果遇到 | 使用 |
|---|---|
| 员工想安装一个 Skill 或 MCP Server | [K03 AI 组件准入扫描器](#k03) |
| 希望全公司只从一个来源安装 | [K04 内部制品仓库与 MCP 注册中心](#k04) |
| 业务部门要引入外部编码 Agent | [K28 外部 Agent 准入](#k28) |
| 模型或护栏更新后，想确认没有退步 | [K05 红队与评估流水线](#k05) |

> 🎯 打个比方：K03 是海关查验，K04 是有追溯码的仓库。类比的局限：货物入库后不会变，Skill 指向的网页会变，所以还要限制运行时。

## 2. 产品怎样协作

```mermaid
flowchart TB
    subgraph A["① 检查 · 进入之前"]
        direction TB
        a1["K03 准入扫描器<br/>Skill · MCP · 规则 · 模型文件"]
        a2["K28 外部 Agent 准入<br/>问卷 · 程序包 · 试运行"]
        a3["K05 红队与评估<br/>攻击成功率 · 误拒率"]
    end
    subgraph B["② 分发 · 唯一来源"]
        direction LR
        b1["✋ 第二人评审"] --> b2["签名和哈希"] --> b3[("K04 内部市场")]
    end
    subgraph C["③ 持续 · 上架之后"]
        direction TB
        c1["K04 重新扫描 · 撤销 · AI-BOM"]
        c2["K05 回归测试"]
    end
    A ==>|"扫描报告和动态测试结果"| B
    B ==>|"安装记录"| C
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#e3ebf9,stroke:#2f66c9
    style C fill:#f8edcc,stroke:#b38300
```

读图要点：

- 评审的、签名的和安装的是同一份字节。中间没有重新下载。
- 扫描一定有漏报，所以第 ③ 层会用新规则重新扫描，并能撤回已安装的组件。
- 局限：这些产品管组件，不管组件运行时做什么。运行时由 [P04](P04-runtime.md) 的产品约束。

## 3. 产品介绍

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。"局限"说明这个 MVP 做不到什么；"引入的风险"和"实现难点"适用于这一类产品，也包括采购的产品。

### <a id="k03"></a>K03 AI 组件准入扫描器

**在安装之前扫描 Skill、MCP、规则文件和模型文件。**

Skill 和 MCP 用自然语言指挥 Agent，也能附带脚本。安装一个恶意组件，等于把权限交给攻击者。

MVP 能做到：

- 先下载到隔离目录，不执行代码，再扫描。
- 规则检查隐藏字符、注入语句、凭证读取、下载后执行和工具描述中的指令。
- 大模型判断语义。它只能加严，不能删除规则的发现。
- 模型文件按白名单检查 pickle，并严格校验 safetensors。检查时不加载文件。
- Hook 在 Claude Code 和 Codex 安装或加载组件之前触发扫描。

```bash
uv run adss scan <Skill 目录 | MCP 配置 | 规则文件 | 仓库>
uv run adss scan . --format sarif --fail-on reject   # 用于 CI
uv run adss model-scan <模型文件或目录>
uv run adss eval samples --llm off                 # 统计漏报和误报
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 对 Skill、MCP Server、IDE 插件、浏览器扩展、规则文件、模型文件、依赖包做静态扫描和沙箱动态测试；比对版本差异；输出带证据的裁决 |
| 支持的控制 | [05](../chapters/05-ai-assisted-development.md)：DEV-05、DEV-15；[07](../chapters/07-agent-automation.md)：AGT-04、AGT-05；[09](../chapters/09-model-security.md)：MDL-04；[11](../chapters/11-ai-supply-chain.md)：SCM-03、SCM-06、SCM-07、SCM-10、SCM-13 |
| 设计参考 | mcp-scan、picklescan 类工具 |
| 验证 | 自动化测试；真实模型：13 个恶意样本，只用规则拒绝 7 个，加上大模型拒绝 13 个；9 个正常样本全部通过 |
| 局限 | 会漏报；不扫描间接依赖和远程 MCP Server 的代码；需要人工评审补充 |
| 引入的风险 | **"扫描通过"被当作可信；扫描器自己被攻击。** 扫描器解析攻击者提供的文件，自己就是入口。大模型判定会被样本中的文字影响。误报会拦住正常工具。 |
| 实现难点 | **恶意意图写在自然语言中。** 说明文字里的恶意指令没有固定特征。组件可以在安装后再下载内容，或者在更新时才变坏。攻击者能先用同一个扫描器试到通过。 |
| 降低方法 | 扫描在隔离环境中运行，不执行样本。模型只能加严。通过后仍要限制权限，并定期重新扫描 |
| 生产选择 | 自研规则 + 开源引擎。示例：mcp-scan 类 MCP 扫描工具、modelscan、picklescan、GuardDog、Semgrep 自定义规则 |

### <a id="k04"></a>K04 内部制品仓库与 MCP 注册中心

**企业内部的 Skill 市场：上架评审、签名、安装校验和撤销。**

公共市场的组件随时可以改变。企业需要一个来源，知道谁评审过，也能一次撤掉所有安装。

MVP 能做到：

- 提交时扫描，并保存扫描过的同一份字节。
- 用沙箱（K14）运行组件自带的脚本，记录行为。
- 由第二个人评审后签名。发布者不能评审自己的组件。
- 安装时先校验签名和哈希，再解包。
- 撤销后，每台设备同步时把组件移到隔离区。规则更新后，重新扫描已上架的组件。
- 导出 CycloneDX 格式的 AI-BOM。

```bash
uv run adss registry submit <Skill 目录> --version 1.0.0 --by <发布者>
uv run adss registry publish <名称> 1.0.0 --by <评审人>
uv run adss registry install <名称> --client claude
uv run adss registry revoke <名称> --reason <原因>    # 每台设备再运行 adss registry sync
uv run adss registry bom
uv run adss install skill <来源> --client claude     # 没有市场时：先扫描，再安装扫描过的副本
uv run adss status                                  # 比对已安装的 Skill 和登记记录
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 唯一获取来源；版本锁定与哈希校验；隔离区；一键下架；生成 AI-BOM |
| 支持的控制 | [05](../chapters/05-ai-assisted-development.md)：DEV-20；[07](../chapters/07-agent-automation.md)：AGT-04；[11](../chapters/11-ai-supply-chain.md)：SCM-01、SCM-05、SCM-06、SCM-12、SCM-15、SCM-17、SCM-18；[20](../chapters/20-product-lifecycle.md)：PDL-18；[21](../chapters/21-cloud-deployment-external-ai.md)：CLD-27、CLD-28、CLD-29、CLD-30 |
| 设计参考 | 插件市场清单；制品库冷静期 |
| 验证 | 自动化测试 |
| 局限 | 没有图形界面；不代理 npm 和 PyPI；签名密钥在本机，生产环境使用硬件或云端签名服务 |
| 引入的风险 | **一次错误上架会影响全公司。** 市场是全公司的安装来源。签名密钥或管理员账号失守，等于向每台电脑发布代码。员工会认为市场里的内容不需要再判断。 |
| 实现难点 | **审核速度跟不上更新速度。** 版本更新频繁，每次都要重新评审。有些插件在运行时拉取远程内容，锁定版本没有用。撤销需要推到每台终端，离线设备收不到。 |
| 降低方法 | 发布者与评审者分离。签名密钥放进硬件。设冷静期。撤销后检查终端的实际状态 |
| 生产选择 | 采购或开源 + 自研注册中心。示例：JFrog Artifactory、Sonatype Nexus、Harbor；CycloneDX（含 ML-BOM） |

### <a id="k28"></a>K28 外部 Agent 准入

**评估外部 AI Agent：问卷、程序包检查和受监视的试运行。**

外部编码 Agent 同时拿到代码、命令行和网络。厂商的隐私开关不一定有效。

MVP 能做到：

- 问卷的每个回答都要有证据。没有回答按不满足处理。
- 检查程序包中没有声明的域名、整库上传、跳过权限和远程下载执行。
- 在沙箱中对一个假仓库试运行，把实际连接和声明比对。
- 假仓库的内容不可压缩。上传量接近仓库大小时，判为疑似上传整个仓库。

```bash
uv run adss agent-admit examples/external-agent.yaml --package <解包目录> -- <试运行命令>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 准入问卷；程序包检查；沙箱试运行；实际出站与声明比对 |
| 支持的控制 | [11](../chapters/11-ai-supply-chain.md)：SCM-20；[21](../chapters/21-cloud-deployment-external-ai.md)：CLD-17、CLD-20、CLD-23、CLD-24、CLD-25、CLD-26 |
| 设计参考 | 公开事件中的抓包方法 |
| 验证 | 自动化测试 |
| 局限 | 试运行时间短；遇到登录页就停止；不解密流量；上线后要持续监控上传量 |
| 引入的风险 | **试运行本身会泄露数据。** 未经批准的 Agent 在试运行时就可能上传文件。评估结论会过期，但是员工仍然引用它。 |
| 实现难点 | **一次通过不代表以后不变。** 闭源 Agent 的行为由服务端决定，随时可以改变。证书固定会阻止抓包。登录后才有的功能，试运行看不到。 |
| 降低方法 | 使用假数据和一次性环境。批准写明版本和到期日。上线后持续比较上传量和目的域名 |
| 生产选择 | 自研流程 + 沙箱。示例：T03 问卷 + K14 + 抓包工具 |

### <a id="k05"></a>K05 红队与评估流水线

**用攻击样本测试模型、护栏和 Agent，并防止退步。**

提示注入没有完备的防御。没有持续测试，企业不知道哪次更新让防御失效。

MVP 能做到：

- 探针和变形分开：同一个攻击可以加空格、零宽字符或 Base64。
- 同时报告攻击成功率和误拒率，防止用"全部拒绝"换取好看的数字。
- 保存基线。新结果变差时返回失败，可以接入 CI。
- 在真实模型上运行带工具的 Agent，比较有网关和没有网关的结果。成败看实际动作，不看回答。

```bash
uv run adss redteam run guard                      # 测试护栏规则，不联网
uv run adss redteam run model --model <模型> --save 基线.json
uv run adss redteam run model --model <模型> --baseline 基线.json
uv run adss redteam agent --model <模型>            # 有网关和没有网关的对比
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 攻击样本库；接入 CI；T × R 矩阵用例；越狱率、拒答率和幻觉率趋势；事故样本回归 |
| 支持的控制 | [06](../chapters/06-ai-applications-rag.md)：APP-04、APP-19；[07](../chapters/07-agent-automation.md)：AGT-06；[09](../chapters/09-model-security.md)：MDL-05、MDL-06、MDL-13、MDL-16；[12](../chapters/12-ai-output-security.md)：OUT-17；[15](../chapters/15-monitoring-detection-response.md)：DET-13、DET-19 |
| 设计参考 | garak、PyRIT、AgentDojo |
| 验证 | 自动化测试；真实模型：同一模型没有网关时外发 8 / 36，有网关时 0 / 36 |
| 局限 | 探针少；没有多轮攻击；不能代替人工红队 |
| 引入的风险 | **攻击样本外泄；测试触及真实系统。** 红队 Agent 带着真实工具测试时，会发出真实的邮件和写操作。攻击样本库泄露后，可以直接用于攻击。 |
| 实现难点 | **通过测试不代表能防住真人。** 攻击者会针对防护调整方法，固定样本测不出来。结果有随机性，一次通过没有意义。评判模型自己也会判错。 |
| 降低方法 | 测试环境使用假工具和假数据。每个样本重复多次，报告比例。定期加入人工红队。同时测量过度拒答 |
| 生产选择 | 开源 + 自研样本库。示例：garak、PyRIT、promptfoo |
