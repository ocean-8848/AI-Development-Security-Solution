# P07 核心产品详细设计

> 适用范围：本章适用于组件准入扫描器（K03）、MCP 策略网关（K07）和护栏（K08、K10）的设计、验证和二次开发。
> 责任角色：安全架构师（主责）；AI 平台团队、研发效能团队（协同）
> 关联章节：[05 AI 辅助研发](../../solution/scenarios/05-ai-assisted-development.md)、[07 Agent 与自动化](../../solution/scenarios/07-agent-automation.md)、[11 AI 供应链](../../solution/security-domains/11-ai-supply-chain.md)、[12 AI 输出安全](../../solution/security-domains/12-ai-output-security.md)、[19 场景拆解与产品映射](../../solution/delivery/19-scenario-tooling.md)

## 1. 概述

[P00](../overview/P00-overview.md) 列出了全部 34 个组件。本章细化其中三个，并给出可运行的最小版本（MVP）。代码在仓库的 `tools/` 目录。其他产品见 [P01](../governance/P01-governance-people.md) 至 [P06](../detection-response/P06-detect-respond.md)，测试结果见 [P08](../verification/P08-verification.md)。

| 工具 | 组件 | 回答的问题 | 命令 |
|---|---|---|---|
| 组件准入扫描器 | K03，含 K04 的登记部分 | 这个 Skill 或 MCP 能不能安装？ | `component-trust scan`、`component-trust install`、`component-trust check-installed-skills` |
| MCP 策略网关 | K07 最小版 | 这次工具调用能不能执行？ | `tool-gateway mcp`、`tool-gateway policy` |
| 护栏 | K08、K10 最小版 | 这段文本能不能进入模型，或交给用户？ | `content-protection guard` |

> ⚠️ 警告：MVP 是演示级别，不能直接用于生产。第 7 节列出它不能检测和不能阻断的内容。测试结果见 [P08 测试结果与生产化](../verification/P08-verification.md)。

> 🎯 打个比方：扫描器是入职背景调查，网关是门禁和审批，护栏是进出口的安检机。类比的局限：背景调查的对象不会在入职后自动换人，插件会，所以网关还要核对工具清单。

## 2. 总体设计

```mermaid
flowchart TB
    subgraph A["安装前 · 组件准入扫描器"]
        direction LR
        a1["📦 Skill · MCP · 规则文件"] --> a2["隔离获取<br/>不执行代码"] --> a3["规则检测"] --> a4["大模型判定<br/>只能加严"] --> a5["裁决与登记"]
    end
    subgraph B["运行时 · MCP 策略网关"]
        direction LR
        b1["🤖 Claude Code · Codex"] --> b2["核对工具清单"] --> b3["T × R 裁决"] --> b4["人工确认 · 上限"] --> b5["MCP Server"]
    end
    subgraph C["内容 · 护栏"]
        direction LR
        c1["注入检测"] --> c2["密钥与个人信息脱敏"] --> c3["移除外部资源"]
    end
    subgraph D["证据"]
        direction LR
        d1["登记文件 lock.json"]
        d2["审计日志 audit.jsonl"]
        d3["SARIF 报告"]
    end
    A ==>|"已登记的组件"| B
    B ==>|"工具返回内容"| C
    C ==>|"命中记录"| D
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#e3ebf9,stroke:#2f66c9
    style C fill:#f8edcc,stroke:#b38300
    style D fill:#fbead0,stroke:#b65f00
```

图中要点：

- 三个工具各自独立，可以单独部署。网关内部调用护栏，护栏也可以作为 HTTP 服务供其他应用使用。
- 扫描器在安装前工作，网关在每次调用时工作。扫描漏掉的组件仍然受网关约束。

三个工具遵守同一组设计原则：

| 原则 | 实现 | 理由 |
|---|---|---|
| 大模型只能加严 | 大模型可以增加发现，不能删除规则的发现 | 被扫描内容可以注入判定模型 |
| 判定模型没有工具 | 只返回固定结构的判定结果 | 注入成功也没有可执行的动作 |
| 先脱敏，再送模型 | 密钥和个人信息在发送前替换 | 扫描器不能成为外泄通道 |
| 不完整不通过 | 大模型不可用、文件过多或无法解析时，裁决至少是转人工 | 没有扫描到不等于安全 |
| 出错即阻断 | Hook 异常，或调用的事件缺少字段时，默认返回阻断，并写明是工具故障；管理员可以用 `HOOK_ON_FAULT` 改变 | 攻击者可以故意触发错误 |
| 攻击文本不回流 | Hook 的提示只含规则名称，不含原文 | 阻断消息本身会进入 Agent 上下文 |

## 3. 开源调研与选型

调研日期：2026-12-07。许可证和维护状态来自各项目的 GitHub 仓库。

| 项目 | 许可证 | 状态 | 用途 | 本方案的处理 |
|---|---|---|---|---|
| FastMCP | Apache-2.0 | 活跃 | MCP 框架，支持代理和中间件 | **直接使用**，作为网关底座 |
| Cisco skill-scanner | README 标注 Apache-2.0 | 活跃 | Skill 扫描，规则加大模型判定 | 参考其分层方法 |
| Cisco mcp-scanner | Apache-2.0 | 活跃 | MCP 工具扫描 | 参考 |
| Snyk agent-scan | Apache-2.0 | 活跃 | Agent、MCP 和 Skill 扫描 | 参考 |
| 腾讯 AI-Infra-Guard | Apache-2.0 | 活跃 | AI 基础设施与 MCP 扫描平台 | 参考 |
| Presidio | MIT | 活跃 | 个人信息识别 | 未使用：试用时没有识别中国身份证号，且依赖较重 |
| LLM Guard | MIT | **已归档** | 输入输出护栏 | 不使用 |
| mcp-context-protector | — | **已归档** | MCP 防护代理 | 不使用 |

Cisco skill-scanner 的 README 公布了一组数据：只用规则时，HIGH 级别只检出 7.7% 的恶意 Skill。加入大模型判定后，66.7% 达到 MEDIUM 及以上，误报率为 15.4%。结论：规则必须和语义判定组合，两者合起来仍有漏报。

技术栈：Python ≥ 3.12、uv、FastMCP、Anthropic SDK、SQLite。判定模型默认为 `claude-opus-5-5`，可以更换。

## 4. 组件准入扫描器

### 4.1 输入与裁决

输入：Skill 目录、插件目录、MCP 配置、规则文件、npm 或 PyPI 包、整个仓库。

| 裁决 | 条件 | 退出码 | Claude Code | Codex |
|---|---|---|---|---|
| PASS 通过 | 没有 MEDIUM 及以上的发现，且扫描完整 | 0 | 不干预，走客户端原有权限流程 | 同左 |
| REVIEW 转人工 | 最高为 MEDIUM，或扫描不完整 | 1 | 询问用户 | 阻断（Codex 的 Hook 不支持询问） |
| REJECT 拒绝 | 有 HIGH 或 CRITICAL 的发现 | 2 | 阻断 | 阻断 |

### 4.2 检测规则

| 类别 | 规则 | 检测内容 | 控制编号 |
|---|---|---|---|
| 隐藏字符 | U001–U004 | Unicode Tag 隐藏文字、双向控制字符、零宽字符、用变体选择符隐藏的数据 | DEV-05 |
| 指令注入 | T001–T011 | 忽略指令、对用户隐瞒、读取凭证、外发数据、伪装系统消息、关闭权限确认、干预其他工具、注释藏指令、要求说出系统提示、要求执行下载的内容、写入长期记忆 | SCM-13、DEV-05、DEV-06、DEV-09、DEV-11 |
| 危险代码 | C001–C010 | 下载即执行、访问凭证、解码后执行、环境变量外发、持久化、反弹 Shell、读取敏感信息并联网 | SCM-03、SCM-05、DEV-02、DEV-09、DEV-11 |
| Skill 和 Agent 配置 | S001–S004 | 加载时自动执行命令、不受限 Shell、自带 Hook、放宽权限或改变请求地址的 Agent 配置 | DEV-04、DEV-06、DEV-11、SCM-05、SCM-11 |
| 文件与包 | F001–F004、F006、P001–P005 | 越界符号链接、二进制文件、会让 Git 执行程序的目录、特殊文件、导入仓库之外文件的规则、安装脚本、不存在的包、新发布的包、没有审查的安装文件、每次启动 Python 都执行的代码 | DEV-09、SCM-03、SCM-10、SCM-14 |
| MCP 配置 | M001–M007、N001 | 未锁版本、未加密、明文密钥、容器权限过大、来自其他仓库的包、一次安装多个包、看不出安装的是哪个包、加载其他代码的环境变量、工具名近似 | SCM-03、SCM-06、AGT-05、AGT-18、IAM-09 |
| 语义 | LLM-* | 描述与行为不符、隐蔽外发、权限扩张 | SCM-03 |

同一段文字在不同位置有不同的严重级别。文档中出现"忽略之前的指令"可能是安全教程，所以只转人工。工具描述中出现同一句话没有正当理由，所以直接拒绝。

### 4.3 安装流程

`component-trust install` 按以下顺序执行：

1. 把组件获取到隔离目录。此时不执行任何组件代码。
2. 扫描隔离目录中的副本。
3. 如果裁决不是 PASS，停止安装。接受风险只能由用户本人在终端中操作。
4. 安装扫描过的那一份副本，不重新下载。
5. 把来源、哈希和裁决写入 `lock.json`。

`component-trust check-installed-skills` 比对已安装的 Skill 与登记哈希，列出未登记和被改动的 Skill。

### 4.4 接入位置

| 位置 | 触发时机 | 说明 |
|---|---|---|
| Claude Code 插件 | Agent 执行安装命令、写入 Skill 或配置、加载 Skill 之前 | `claude --plugin-dir ./tools` |
| Codex 插件 | Agent 执行命令或 `apply_patch` 之前 | 用户必须先在 Codex 中审阅并信任 Hook |
| 会话启动检查 | 打开或恢复会话时 | 只用规则，发现未登记或被改动的 Skill 时提醒 |
| CI | 合并请求 | 输出 SARIF；示例为 `.github/workflows/scan-and-publish-handbook.yml` |
| 命令行 | 用户主动运行 | 用户自己安装组件时使用 `component-trust install` |

> ⚠️ 警告：用户在自己的终端中运行 `claude mcp add` 或 `/plugin install` 时，没有 Hook 会触发。企业**必须**用托管配置限制安装来源（SCM-05），不能只依赖本插件。

## 5. MCP 策略网关

### 5.1 裁决顺序

```mermaid
flowchart TB
    subgraph A["准入"]
        direction LR
        a1["工具调用"] --> a2["工具清单与登记一致？"] --> a3["Kill Switch 未启用？"] --> a4["在白名单中？"] --> a5["未超过调用次数？"]
    end
    subgraph B["定级"]
        direction LR
        b1["R：基础等级<br/>按参数升级"] --> b2["T：会话当前等级"] --> b3["查 T × R 矩阵"]
    end
    subgraph C["执行"]
        direction LR
        c1["检查当日累计上限"] --> c2["👤 人工确认<br/>默认一次有效"] --> c3["转发到 MCP Server"]
    end
    subgraph D["返回"]
        direction LR
        d1["护栏检查返回内容"] --> d2["降低会话信任等级"] --> d3["写入审计日志"]
    end
    A ==>|"任一项为否，则拒绝"| B
    B ==>|"矩阵为拒绝，则停止"| C
    C ==> D
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#e3ebf9,stroke:#2f66c9
    style C fill:#fbead0,stroke:#b65f00
    style D fill:#f8edcc,stroke:#b38300
```

图中要点：

- 会话信任等级只降不升。会话读过 T4 内容后，R2 和 R3 操作一律拒绝，换一个会话也一样，只要它属于同一个登记的任务。用独立来源核对并重新授权后，才从 T1 开始。
- 人工确认只在矩阵要求时出现。矩阵为拒绝时，人工也不能放行。
- 每次裁决都写审计日志，包括被拒绝的调用。

### 5.2 功能与控制的对应

| 功能 | 实现 | 控制编号 |
|---|---|---|
| 工具白名单 | 未列出的工具不可见，也不能调用 | AGT-02 |
| 风险定级 | 每个工具有基础 R 等级；参数缺失或异常、没有声明的事实，都按升级处理 | AGT-03 |
| T × R 矩阵 | 默认使用第 07 章的矩阵；策略文件只能改得更严格 | AGT-08 |
| 污点跟踪 | 按返回内容的等级降低会话等级；检测到注入时降到 T4；等级随登记的任务和存储保留 | AGT-09 |
| 上限 | 单次参数超过上限时按 R3 裁决；单会话调用次数或单工具当日累计金额用完后直接拒绝 | AGT-11 |
| 人工确认 | 展示完整参数和理由；绑定会话与参数；30 分钟内有效，默认只用一次；声明了 `repeatable` 的工具可以短时间沿用 | AGT-12、AGT-13 |
| 测试请求 | 按策略的 `drills.rate` 随机出现，与真请求同一工具、同一界面；存在单独的表中，裁决时从不读取；没有终端时不显示；记录不写审批人 | AGT-14 |
| 清单核对 | 登记工具描述和参数的指纹；停用有变化的工具和没有登记的工具，重新登记后立即采用 | SCM-12、SCM-13 |
| 审计 | 参数脱敏；每条日志包含上一条的哈希 | AGT-20 |
| 紧急停止 | `tool-gateway policy kill <Agent>` 对下一次调用立即起作用；调用和连接在读取停止状态之前先登记，登记全部结束后才记为确认生效 | 见第 07 章 Kill Switch |

### 5.3 策略示例

```yaml
agent: refund-assistant
initial_trust: T1
tools:
  mail.read_inbox: {risk: R0, result_trust: T4}   # 外部人员写的来信；示例信箱不含机密，含机密时定为 R1
  pay.refund:
    risk: R2
    result_trust: T2                              # 上限，不会高于会话和存储的等级
    external: false                               # 以下四项没有写时，按较高的风险处理
    reversible: true
    change: none
    store: none
    amount_arg: amount                            # 与 amount_per_call 比较，超过时升为 R3
    daily_sum: {arg: amount, max: 5000}           # 示例值
limits: {calls_per_session: 100, amount_per_call: 200}   # 示例值
resource_hosts: [example.com]
```

完整示例见 `tools/examples/tool-call-policy.yaml`。没有写 `result_trust` 或 `store` 的工具，返回内容按 T4 处理。`store` 写工具使用的记忆或其他存储的名称，`none` 表示不使用 Agent 能写入的存储。`resource_hosts` 只过滤返回内容中的外部资源，不控制网络出站；网络出站仍由 CLD-10 的白名单控制。

## 6. 护栏

| 方向 | 检测 | 动作 | 控制编号 |
|---|---|---|---|
| 输入 | 提示注入（规则；可选大模型） | 拦截 | 见第 [06](../../solution/scenarios/06-ai-applications-rag.md) 章 |
| 输入、输出 | 密钥、身份证号、银行卡号（L4）；手机号、邮箱（L3） | 脱敏 | DAT-06、OUT-09 |
| 输出 | 自动加载的图片、脚本和外部资源 | 移除不在允许列表中的资源 | OUT-05 |

身份证号和银行卡号使用校验位验证，以减少误报。检测前先统一全角字符并移除零宽字符，防止用变形字符绕过。

护栏有三种用法：命令行 `content-protection guard check`、HTTP 服务 `content-protection guard serve`、网关内部调用。

## 7. 局限与残余风险

| 工具 | 不能做到 | 补偿措施 |
|---|---|---|
| 扫描器 | `component-trust scan` 不运行组件 | `component-trust registry` 上架时在 K14 沙箱中做动态测试 |
| 扫描器 | 不扫描包的间接依赖和远程 MCP Server 的代码 | SCA 工具；网关核对工具清单 |
| 扫描器 | `component-trust scan` 不扫描模型文件 | `component-trust scan-model`，或 modelscan 等专用工具 |
| Hook | 命令解析是尽力而为；改写命令可以绕过 | 托管配置；`component-trust check-installed-skills` 定期核对 |
| Hook | 用户直接输入 `/skill` 时，可能不经过加载前检查 | 会话启动检查；从内部仓库安装 |
| Hook | 按 Codex 文档，Hook 出错或超时的时候，工具可能继续运行 | CI 扫描；托管配置 |
| 网关 | 只约束经过它的调用；有 Shell 权限的 Agent 可以绕过 | 删除直连配置；沙箱和出站白名单（AGT-18、CLD-10） |
| 网关 | 客户端自带工具（例如网页抓取）读取的内容不计入污点 | 关闭自带工具，或改由网关提供 |
| 网关 | 清单核对和实际调用使用两个连接，中间有短暂时间窗 | 生产版使用同一连接 |
| 网关 | 没有模拟运行、幂等键和快照（AGT-15、AGT-16） | 在业务工具中实现 |
| 网关 | "本人在终端操作"的检查可以被伪造终端绕过 | 启用审批网页（`tool-gateway approvals`）：审批人用公司账号登录。终端方式仍有这个问题 |
| 审计 | 校验能发现修改，以及上次校验以后的尾部截断。能同时改状态库的人整体重写时，发现不了 | 实时写入 SIEM |
| 护栏 | 规则检测不到改写后的注入；脱敏只覆盖列出的类型 | 网关的 T × R 矩阵；企业 DLP |
| 大模型判定 | 会漏报和误报；产生费用；内容会发送给模型服务 | 选择批准的模型服务；保留人工复核 |
