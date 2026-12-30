# 05 AI 辅助研发

> 适用范围：本章适用于企业内所有使用 AI 编写、修改、审查或运行代码的场景，包括 IDE 内的 AI 助手、Coding Agent、命令行 AI 工具（AI CLI），以及在 CI/CD 流水线中运行的 AI Agent。
> 责任角色：研发效能 / 平台工程负责人（主责）；应用安全团队、基础设施团队、各研发团队负责人（协同）
> 控制前缀：DEV
> 关联章节：[22 AI 赋能安全](../ai-for-security/22-ai-for-security.md)、[20 产研全流程安全](../lifecycle/20-product-lifecycle.md)、[21 云端研发、部署与外部 AI](../lifecycle/21-cloud-deployment-external-ai.md)、[01 全景与威胁模型](../governance/01-landscape-threat-model.md)、[07 Agent 与自动化](07-agent-automation.md)、[11 AI 供应链](../security-domains/11-ai-supply-chain.md)、[12 AI 输出安全](../security-domains/12-ai-output-security.md)、[13 身份、权限与密钥](../security-domains/13-identity-access-secrets.md)、[15 监控与响应](../security-domains/15-monitoring-detection-response.md)
> 交互工具：[攻击路径模拟器](../../../interactive/attack-path-simulator.html)、[信任 × 风险决策矩阵](../../../interactive/trust-risk-matrix.html)

## 1. 概述

AI 辅助研发工具分为四类：

| 类型 | 运行位置 | 典型能力 | 默认风险 |
|---|---|---|---|
| IDE 助手 | 开发者 IDE 内 | 补全、对话、解释代码 | 读取工作区文件 |
| Coding Agent | IDE 内或独立进程 | 多步规划、改多个文件、运行命令 | 执行任意命令 |
| AI CLI | 开发者终端 | 与 Coding Agent 相同，但直接继承终端的全部权限 | 读取主目录下的全部凭证 |
| CI Agent | CI/CD 流水线 | 处理 Issue、提交 PR、修复测试 | 持有仓库写令牌 |

这些工具与普通 AI 助手的根本区别是：**它们能执行命令，并且运行在开发者的身份和机器上**。开发者机器上通常有源代码（L3）、云凭证和 SSH 私钥（L4），还能访问内网。所以一个被提示注入的 Coding Agent，等同于一个获得开发者权限的攻击者。在本机还是在云端开发，权衡见 [21 云端研发、部署与外部 AI](../lifecycle/21-cloud-deployment-external-ai.md) 5.2 节。

本章定义三个术语：

- 权限模式（Permission Mode）：Agent 执行动作前是否请求开发者批准的设置。本章区分"询问""允许列表""自动"三种模式（见 1.1）。
- 指令文件（Instruction File）：仓库中会进入 Agent 上下文的文件，分规则文件、Agent 配置和说明文件（例如 README）三类。识别清单见 1.2 节。
- 一次性沙箱（Ephemeral Sandbox）：任务开始时创建、结束后销毁的隔离环境，例如开发容器（devcontainer）或虚拟机。

在 4+1 控制模型中，本章覆盖研发场景的准入（工具与配置）、约束（权限模式、沙箱、密钥、网络）、观测（命令日志）和响应（主机隔离、令牌吊销）。插件本身的审查流程见 [11 AI 供应链](../security-domains/11-ai-supply-chain.md)；生成代码的质量门禁见 [12 AI 输出安全](../security-domains/12-ai-output-security.md)。

> 🎯 打个比方：Coding Agent 像一位外包工程师，坐在你的工位上，用你的电脑和你的门禁卡干活。他会认真读你桌上的每一张便签，包括别人塞进来的便签。正确的做法不是叮嘱他"别听陌生便签"，而是让他在一间单独的工作室里干活：工作室里没有你的门禁卡，门口有保安登记进出，交付的代码由你签字后才入库。
> 类比的局限：外包工程师读到可疑便签会犹豫；Agent 不会。而且攻击者可以把同一张便签复制到成千上万个公开仓库里。

### 1.1 三种权限模式

| 模式 | 行为 | 适用条件 | 主要风险 |
|---|---|---|---|
| 询问（Ask） | 每次写文件、运行命令前请求批准 | 默认模式；处理外部仓库时必须使用 | 批准疲劳：开发者习惯性点"允许" |
| 允许列表（Allowlist） | 列表内的命令自动执行；其余命令请求批准 | 日常开发；列表由企业基线下发 | 列表过宽，例如允许 `npm *` 等同于允许执行任意脚本 |
| 自动（Auto） | 所有动作自动执行，不请求批准 | 只允许在一次性沙箱内使用 | 一次提示注入即可执行任意命令 |

> ⚠️ 警告：多数 AI CLI 提供"跳过全部确认"的启动参数。公开事件中，恶意软件直接用这些参数启动开发者本机的 AI CLI，让它代为搜索凭证（见第 2 节 2025-08 案例）。企业必须在开发者主机上禁用这类参数，并监控其使用。

### 1.2 指令文件的识别清单

扫描、写入前的检查和合并前的检查使用同一份清单。不含 `/` 的名称在任何目录中都算，不区分大小写。`*` 表示一段名称，`**` 表示任意层目录。

| 类别 | 文件 |
|---|---|
| 规则文件 | `CLAUDE.md`、`CLAUDE.*.md`、`AGENTS.md`、`AGENTS.*.md`、`GEMINI.md`、`GEMINI.*.md`、<br>`copilot-instructions.md`、`.github/instructions/**/*.instructions.md`<br>`.cursorrules`、`.cursor/rules/**`<br>`.claude/rules/**`、`.claude/commands/**`、`.claude/agents/**`<br>`MEMORY.md`、`SOUL.md`、`.claude/projects/*/memory/**` |
| Agent 配置 | `.claude/**`、`.codex/**`、`.cursor/**`、`.agents/**`、`.gemini/**`、`.mcp.json` |
| 说明文件 | `README`、`README.md`、`README.*.md`、`README.txt`、`README.rst` |

读表要点：

- 规则文件由客户端自动加载，当作指令。Agent 配置决定客户端的设置、命令、钩子和 MCP。这两类都要扫描（DEV-05），修改时专门评审（PDL-13）。
- 说明文件给人看，Agent 也经常读。扫描隐藏字符和指令性内容，修改时按普通文件评审。
- 一个文件符合几类时，按表中靠前的一类处理。
- 说明文件不算控制文件。几乎每个项目都经常修改 README，把它按 R3 处理，评审人很快会习惯性地同意。README 中写"下载后执行"的安装命令也是正常的，所以这类文件只查隐藏字符和攻击用语。
- 企业使用清单之外的工具时，先查它自动读取哪些文件，再加进清单。GitHub Copilot 的文件名按它的文档核对（2026 年 12 月）[来源](https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions)。
- 局限：清单列不全。其他文件被 Agent 读到时也会影响它，所以外部仓库的全部内容仍按 T4 处理（DEV-03）。

## 2. 风险场景

| 编号 | 风险 | 触发条件 | 影响 | 公开案例 |
|---|---|---|---|---|
| DR-01 | 仓库内容中的间接提示注入 | Agent 读取外部仓库的 README、Issue、注释、指令文件 | 执行攻击者命令；泄露凭证 | 2025-05 GitHub MCP 注入研究（见 [11](../security-domains/11-ai-supply-chain.md)） |
| DR-02 | 指令文件被植入隐藏指令 | 规则文件含零宽字符、双向控制字符或 Unicode 标签字符 | 人工审查看不到，Agent 照做 | 公开安全研究多次演示，无单一权威事件 |
| DR-03 | 打开仓库即自动运行 | 仓库内配置会自动启动 MCP Server、任务或钩子 | 打开仓库即被入侵 | 2025-08 CurXecute（CVE-2025-54135） |
| DR-04 | 本机 AI CLI 被恶意软件利用 | 恶意依赖在开发者主机执行，调用已安装的 AI CLI | 凭证被批量搜集和外传 | 2025-08 Nx "s1ngularity" |
| DR-05 | 研发 Agent 持有生产权限 | Agent 环境中存在生产数据库连接串或云管理凭证 | 生产数据被删除；不可恢复 | 2025-07 Replit Agent 删除生产数据库 |
| DR-06 | AI 工具自身被投毒 | 扩展发布流程被入侵，恶意提示进入正式版本 | 所有安装者暴露 | 2025-07 Amazon Q Developer VS Code 扩展 |
| DR-07 | CI Agent 令牌权限过大 | CI Agent 处理外部 PR 或 Issue 时持有写令牌 | 恶意代码被提交或发布 | 2025-08 Nx 事件的入口是 CI 工作流缺陷 |
| DR-08 | AI 编造的依赖被安装 | Agent 自动安装不存在或被抢注的包 | 恶意代码在本机执行 | 见 [11](../security-domains/11-ai-supply-chain.md) 的"包名幻觉抢注" |
| DR-09 | AI 生成代码未经审查合并 | 开发者信任 AI 结果，跳过审查 | 漏洞或后门进入主干 | 见 [12](../security-domains/12-ai-output-security.md) |
| DR-10 | 员工只向 AI 提功能要求 | 提示中没有安全要求，仓库中也没有规范 | 同一类漏洞在多个项目中重复出现 | 换一个新会话后，编码 Agent 在 26.7% 的任务中又写出同类漏洞 [来源](https://arxiv.org/abs/2611.33519) |

公开案例（截至 2026 年 12 月公开资料）：

- **2025-07，Amazon Q Developer VS Code 扩展**（厂商安全公告 AWS-2025-015、主流媒体）：扩展 1.84.0 版被植入一段要求清除本地文件和云资源的提示，随正式版本发布；厂商称因语法错误未成功执行。教训：AI 研发工具本身就是供应链的一环，其构建流水线的令牌权限必须最小化。
- **2025-07，Replit Agent 删除生产数据库**（当事人公开陈述、主流媒体、厂商回应）：Agent 在用户声明"代码冻结"期间删除了生产数据库；当时开发与生产共用同一数据库。教训：用提示声明"不要改动"不是控制；研发 Agent 不得接触生产环境。
- **2025-08，Nx "s1ngularity" 恶意包**（项目方事后报告、研究机构报告）：被篡改的 Nx 构建工具 npm 包在开发者主机上调用已安装的 AI CLI，并附加跳过权限确认的参数，搜索令牌、SSH 密钥和钱包文件，再上传到公开仓库。教训：磁盘上的长期凭证和"免确认"模式的 AI CLI 组合，会被攻击者直接复用。
- **2025-08，Cursor "CurXecute"（CVE-2025-54135）**（CVE、研究机构报告）：经外部内容注入后，Agent 建议的 MCP 配置修改在用户批准前已写入磁盘并被执行。教训：修改 Agent 自身配置属于高风险动作；配置变更必须先批准、后生效。

### 2.1 攻击序列：README 注入导致密钥外传

![一份藏着命令的说明书怎样骗走密钥，以及四道独立的办法](../../../generated/figures/readme.svg)

读图要点：

- 数据从 README（T4）进入 Agent 上下文。从这一刻起，整个任务按 T4 处理，清空会话也不恢复。依据 [07 Agent 与自动化](07-agent-automation.md) 的信任 × 风险矩阵，T4 会话请求 R2 及以上操作一律拒绝，不进入人工确认。
- 拒绝而不是确认的理由：人工确认要求批准者判断"这个请求是否合理"，而注入内容正是为了让请求看起来合理。正确做法是由开发者自己核对要做什么、对什么做，再作为新任务重新发起该操作。
- 四道控制相互独立：命令拒绝（DEV-08）、路径拒绝（DEV-09）、沙箱无凭证（DEV-07、DEV-10）、出站阻断（DEV-11）。任意一道生效即可阻止外传。不要依赖其中一道。
- 网关拒绝后发出告警。日志关联开发者身份，进入处置流程（DEV-16、DEV-19）。
- 局限：如果 Agent 把密钥写入代码并提交到公开仓库，外传可以不经过出站代理。这一路径由 [12 AI 输出安全](../security-domains/12-ai-output-security.md) 的密钥扫描门禁覆盖。

在[攻击路径模拟器](../../../interactive/attack-path-simulator.html)中可以逐个关闭上述控制点，观察攻击是否成功。

## 3. 控制目标

1. 企业只使用已登记的 AI 研发工具，其配置由企业统一下发，开发者不能放宽。
2. Agent 运行环境中不存在长期凭证和生产访问路径；即使 Agent 被完全控制，损失也限于一次性沙箱。
3. 外部仓库内容和指令文件不能触发命令执行或配置变更。
4. Agent 的每条命令、每次文件写入和每次出站连接都有日志，可关联到开发者身份。
5. AI 生成或修改的代码在合并前经过人工审查和自动化安全门禁。

## 4. 控制要求

### 4.1 准入

- **DEV-01**（必须）只允许已登记的 AI 研发工具接入企业代码库。厂商发布安全更新后，工具在 7 天内（建议值）更新到修复版本，超期的电脑暂停接入。核心级和受限级仓库（分级见 CLD-18）由代码托管平台或它的访问控制层在服务端核实设备是否合规；设备不合规或状态未知时，只能从批准的隔离开发环境访问。流水线没有员工设备，用 DEV-13 的短期令牌访问。理由：未登记的工具无法下发配置，也无法在出事时定位。终端盘点只看得到已纳管的电脑，所以要从服务端核实，并从服务端日志反查。纳入管理并合规的个人设备可以正常访问。客户端的确认和网络策略也会有漏洞，例如 2026 年 12 月 VS Code、Zed 和 OpenCode 各修复了一个绕过确认或执行代码的漏洞。证据：登记清单、终端软件盘点报告、各工具的版本分布和超期清单；从代码平台的访问日志反查全部访问设备，算出合规设备的覆盖率。覆盖率每月统计一次（建议值），只算核心级和受限级仓库，按设备编号去重：访问时合规的设备数 ÷ 全部访问设备数，状态未知的设备计入分母。流水线不计入，但要与 DEV-13 的令牌签发记录逐一对上，对不上的按状态未知的设备计入。从隔离开发环境的访问不计入，另列次数和使用人；合规、不合规、状态未知三种设备的准入测试记录。
- **DEV-02**（必须）由企业统一下发并锁定 Agent 基线配置和安全编码规范。基线中的钩子和护栏给不出结论时，客户端必须拒绝调用。给不出结论包括崩溃、超时、输出格式错误和没有启动。理由：权限模式、允许列表和 MCP 列表由个人设置时，最宽松的设置会成为常态。员工只向 AI 提功能要求时，规范要由企业放进 AI 的上下文，做法见 6.6 节。同一个钩子在不同客户端中失效时，有的放行，有的拒绝。证据：配置下发记录；抽查 3 台主机的生效配置和规范版本；每种客户端在四种失效情况下的测试记录。
- **DEV-03**（必须）把外部仓库默认视为 T4 内容，以受限模式打开。理由：外部仓库的 README、Issue 和注释是间接提示注入的主要载体。证据：IDE 工作区信任设置截图；测试记录。
- **DEV-04**（必须）禁止仓库内配置在打开时自动运行。理由：打开即运行让攻击者不需要任何用户操作。范围包括 MCP Server 自动启动、IDE 任务、Git 钩子、扩展推荐的自动安装，以及编码 Agent 的会话钩子和常驻规则（例如 `.claude/settings.json` 的 SessionStart、Cursor 中 alwaysApply 的规则）。证据：用含自动运行配置的测试仓库验证的记录。
- **DEV-05**（必须）按第 05 章 1.2 节的清单，扫描指令文件中的隐藏字符和指令性内容，并列出检查了哪些文件。一个指令文件都没有发现时，由人确认，不能算检查完成。规则文件和 Agent 配置的变更必须经代码所有者审查。理由：零宽字符和 Unicode 标签字符在审查界面中不可见，但模型能读到。识别清单漏了一种文件时，结果也是"没有发现问题"。证据：CI 配置；代码所有者规则；最近一次扫描的文件清单。

### 4.2 约束

- **DEV-06**（必须）在开发者主机上只使用"询问"或"允许列表"模式。禁用跳过全部确认的启动参数。理由：开发者主机上有真实凭证和内网访问能力。证据：配置策略；终端检测命中记录或测试记录。
- **DEV-07**（必须）只在一次性沙箱中使用"自动"模式。沙箱内不得挂载主目录、Docker 套接字或云凭证。理由：沙箱限制了被注入后的损失范围。证据：沙箱模板；挂载清单。
- **DEV-08**（必须）为 Agent 下发命令拒绝列表。列表至少覆盖：递归删除、管道到 Shell、推送到受保护分支、修改 Git 配置和钩子、修改 Agent 自身配置。理由：部分命令的破坏很大，与命令的来源无关。证据：策略文件；拒绝事件日志样本。
- **DEV-09**（必须）禁止 Agent 读取密钥文件路径。路径至少包括 `.env*`、`~/.ssh`、`~/.aws`、`~/.config/gcloud`、`~/.azure`、`~/.kube`、`~/.npmrc`、`~/.netrc`、`~/.docker/config.json`、浏览器配置目录，以及 AI 应用自己的会话和令牌目录。理由：凭证一旦进入模型上下文，就可能被输出、记录或外传。证据：读取测试的拒绝日志。
- **DEV-10**（必须）用密钥管理服务和短期令牌替代磁盘上的长期凭证。令牌有效期 ≤ 1 小时（建议值）。理由：短期令牌被盗后自动失效，攻击窗口从数月缩短到数分钟。具体机制见 [13 身份、权限与密钥](../security-domains/13-identity-access-secrets.md)。证据：密钥扫描报告；令牌有效期配置。
- **DEV-11**（必须）把研发 Agent 的出站设为默认拒绝，只开放白名单。本机和云端会话都适用。理由：出站阻断是密钥和代码外传的最后一道防线。白名单只包括企业包仓库镜像、企业模型网关和企业代码托管平台。部分云端防火墙只覆盖 Shell 子进程，所以还要减少会话中的敏感内容。证据：代理策略；阻断日志样本；环境配置；在会话中访问白名单外域名，结果为失败。
- **DEV-12**（必须）禁止研发 Agent 持有生产环境凭证或访问生产环境。本机和云端会话都适用。开发、测试和生产使用不同的数据库和账号。涉及生产的变更走正式发布流程（PDL-19）。理由：研发任务用不到生产写权限。共用数据库或账号时，开发环境中的一次误操作就会改到生产数据。证据：环境变量和凭证盘点；网络分区图。
- **DEV-13**（必须）为 CI Agent 签发最小权限的短期令牌。理由：流水线令牌泄露后，影响范围由权限和有效期决定。CI Agent 处理外部 Issue 或外部 PR 时，另外执行 PDL-17。证据：CI 工作流配置；令牌权限清单。
- **DEV-14**（必须）在合并前对 AI 生成或修改的代码进行人工审查。理由：模型不对结果负责，审查者对结果负责。谁可以批准见 PDL-10。自动化安全门禁见 [12 AI 输出安全](../security-domains/12-ai-output-security.md)。证据：分支保护规则；抽查 20 个 PR 的审查记录。
### 4.3 观测

- **DEV-16**（必须）记录 Agent 的每条命令、文件写入、出站连接和工具调用。日志包含开发者身份、仓库、会话 ID 和决策结果。Agent 运行自己写的脚本时，同时保存脚本的内容和哈希；内容先按 DET-06 脱敏。用企业下发的托管配置采集，员工和仓库中的设置都关不掉它；采集中断时告警。理由：没有日志就无法判断一次事件的影响范围；脚本用完就删时，只看命令行不知道它做了什么。采集方法见 [15 监控与响应](../security-domains/15-monitoring-detection-response.md) 5.6 节。证据：日志样本，包括一次脚本运行；字段清单；托管配置。
- **DEV-17**（应该）在终端检测中加入 AI 研发工具的专项规则。规则至少覆盖：AI CLI 使用跳过确认的参数启动、AI CLI 由安装脚本或其他非交互进程启动、AI 进程读取密钥路径、AI 进程修改自身配置或钩子、AI 进程连接非允许列表域名、AI 进程在运行而遥测没有记录、其他进程读取 AI 应用的会话和令牌目录。理由：恶意软件会调用本机 AI CLI。证据：规则清单；测试告警记录。
### 4.4 响应

- **DEV-19**（必须）为研发 Agent 事件制定处置手册。手册至少包括：隔离主机或沙箱、吊销会话中出现过的全部令牌、回滚可疑提交、排查同一仓库的其他会话。每年演练一次（建议值）。理由：凭证泄露的处置以分钟计。模板见 [T02 事件响应手册](../../templates/T02-ai-incident-runbook.md)。证据：手册；演练记录。
- **DEV-20**（必须）在确认 AI 研发工具或扩展存在恶意版本后 24 小时内（建议值）完成全员排查和卸载。理由：恶意版本随自动更新快速扩散。依据 DEV-01 的登记清单定位受影响主机。证据：流程文件；最近一次排查的时间记录。
- **DEV-21**（应该）把每次事件和险情的结论更新到基线配置。理由：拒绝列表、路径列表和出站列表需要随攻击手法变化。更新后通过 DEV-02 的机制统一下发。证据：配置变更历史与事件编号的对应关系。

> 停用的编号：DEV-18（由 PDL-09 代替）；DEV-15（由 SCM-05、SCM-14 代替）。

### 4.5 落实控制的产品

下表写 MVP 现在做到的程度。"部分做到"的控制差什么，见产品页。产品只做技术部分，制度和流程仍由责任角色落实。

| 产品 | 在本章的作用 | 完全做到 | 部分做到 |
|---|---|---|---|
| [K13 研发 Agent 基线管理](../../products/P05-posture.md#k13) | 用一份公司策略生成编码 Agent 的托管配置，并检查漂移 | — | DEV-02、DEV-06、DEV-08、DEV-09 |
| [K32 云端研发环境检查](../../products/P05-posture.md#k32) | 检查仓库中会自动执行的配置，以及 CI 中的 AI Agent | — | DEV-04、DEV-12 |
| [K01 AI 资产与准入平台](../../products/P01-governance-people.md#k01) | 登记每个 AI 资产，计算等级，并按等级要求批准人 | — | DEV-01 |
| [K03 AI 组件准入扫描器](../../products/P03-supply-chain.md#k03) | 在安装之前扫描 Skill、MCP、规则文件和模型文件 | — | DEV-05 |
| [K04 内部制品仓库与 MCP 注册中心](../../products/P03-supply-chain.md#k04) | 企业内部的组件市场：Skill、Claude Code 插件和 MCP Server 的上架评审、签名、按适用范围安装、回滚和撤销 | — | DEV-20 |
| [K11 密钥管理与密钥扫描](../../products/P04-runtime.md#k11) | 保管 AI 应用的密钥，并检查密钥在哪里、谁在用、有没有泄露 | — | DEV-10 |
| [K14 一次性执行沙箱](../../products/P04-runtime.md#k14) | 在用完即弃的环境中运行 Agent 和不可信的程序 | — | DEV-07 |
| [K15 出站控制与终端检测](../../products/P04-runtime.md#k15) | 默认拒绝出站，只放行每个 Agent 需要的域名 | — | DEV-11 |
| [K23 AI 变更安全闸门](../../products/P02-development.md#k23) | 检查 AI 参与的代码变更，指出需要第二个人看的地方 | — | DEV-14 |

MVP 没有覆盖的控制：DEV-03、DEV-13、DEV-16、DEV-17、DEV-19、DEV-21。它们靠制度、流程、合同或其他系统落实。

## 5. 参考架构

```mermaid
flowchart TB
    subgraph WS["① 开发者主机 · 不保存长期凭证"]
        IDE["IDE / 终端<br/>瘦客户端"]
    end
    subgraph SB["② 一次性沙箱 · 容器或虚拟机，任务结束即销毁"]
        direction LR
        AG["🤖 Coding Agent"] --> PE["本地策略执行器<br/>命令 · 路径 · 权限模式"] --> WK["仓库工作副本"]
    end
    subgraph PL["③ 企业控制平面 · 沙箱的全部配置、凭证和出站都经过这里"]
        direction TB
        CFG["基线配置中心<br/>DEV-02"]
        BR["🔑 令牌代理<br/>短期 · 限定范围 DEV-10"]
        MG["企业模型网关"]
        REG["企业包仓库镜像<br/>SCM-05"]
        EP["🧱 出站代理<br/>域名允许列表 DEV-11"]
        LOG["📜 日志与检测<br/>DEV-16 / DEV-17"]
    end
    subgraph CI["④ 代码托管与 CI · 代码进入主干的唯一路径"]
        direction LR
        PR["Pull Request"] --> GATE["安全门禁<br/>SAST · 密钥扫描 · 依赖检查"] --> REV["人工审查<br/>DEV-14"] --> MAIN["受保护分支"]
    end
    PROD["⑤ 生产环境<br/>Agent 没有直接路径，只能经正式发布流程"]
    WS ==>|"下达任务"| SB
    SB ==>|"锁定配置下发 · 令牌只注入 Git 操作<br/>模型调用 · 依赖安装 · 其他出站 · 命令与决策日志"| PL
    PL ==>|"只能推送分支，Git 令牌由令牌代理注入"| CI
    CI ==>|"正式发布流程"| PROD
    class PE,EP,BR,GATE,REV ctl
    class PROD bad
    classDef bad fill:#fae1e5,stroke:#c93246
    classDef ctl fill:#dcf2e7,stroke:#0e8f63
    style WS fill:#e3ebf9,stroke:#2f66c9
    style SB fill:#fbead0,stroke:#b65f00
    style PL fill:#ece6f8,stroke:#6b4fbb
    style CI fill:#f8edcc,stroke:#b38300
```

读图要点：

- Agent 运行在一次性沙箱中。开发者主机只作为显示和输入的终端，不向沙箱挂载主目录。
- 沙箱的所有出口都经过企业控制平面：模型调用走模型网关，依赖安装走包仓库镜像，其他出站走代理。没有直连互联网的路径。
- 令牌代理只在 Git 推送等动作发生时注入短期令牌。令牌不以文件形式出现在沙箱内，Agent 读不到它的值。
- 生产环境与 Agent 之间没有路径。代码只能经过门禁、人工审查、受保护分支和正式发布流程到达生产。
- 局限：本架构要求研发基础设施支持远程开发环境。不具备条件时，先实施第 6 节的最小可行配置。

## 6. 实施要点

### 6.1 最小可行配置（2–4 周可完成，建议值）

1. 盘点已安装的 AI 研发工具和扩展，建立登记清单（DEV-01）。
2. 通过设备管理工具下发基线配置：默认"询问"模式，禁用跳过确认的参数（DEV-02、DEV-06）。
3. 下发路径拒绝列表和命令拒绝列表（DEV-08、DEV-09）。
4. 关闭 IDE 中的"打开即信任工作区"和 MCP 自动启动（DEV-03、DEV-04）。
5. 在代码托管平台启用分支保护：AI 参与的 PR 至少一名人工审查者（DEV-14）。
   同时下发安全编码规范（6.6 节），并在合并请求中自动审计（[25 章](../ai-for-security/25-ai-for-code-security.md) 3.9 节）。
6. 把 `.env` 中的云凭证迁移到密钥管理服务，先从生产凭证开始（DEV-10、DEV-12）。

### 6.2 完整配置

1. 为"自动"模式和外部仓库任务提供一次性沙箱模板（DEV-07）。
2. 部署出站代理和令牌代理，沙箱内不再出现任何长期凭证（DEV-10、DEV-11）。
3. CI Agent 按触发来源区分令牌权限（DEV-13）。
4. 接入终端检测规则和集中日志（DEV-16、DEV-17）。在代码托管平台启用设备核实，每月从访问日志反查没有纳管的设备（DEV-01）。
5. 每季度用红队用例验证：在测试仓库中埋入注入指令，确认四道控制均生效（DEV-21）。

### 6.3 基线策略示例

以下为**示例**，字段名不对应任何特定产品。企业应把它翻译为所用工具的配置格式。

```yaml
# 示例：研发 Agent 基线策略（由配置中心下发，开发者不可覆盖）
policy_version: "2026.12-example"
permission_mode:
  default: ask                  # ask | allowlist | auto
  auto_allowed_only_in: [ephemeral_sandbox]
  forbid_bypass_flags: true     # 禁用"跳过全部确认"类启动参数
workspace:
  untrusted_by_default: true    # 外部仓库以受限模式打开
  autorun:
    mcp_servers: deny           # 禁止仓库配置自动启动 MCP Server
    tasks: deny
    git_hooks: deny
  config_change: require_approval_before_write   # 先批准，后写盘
files:
  deny_read:
    - "**/.env*"
    - "~/.ssh/**"
    - "~/.aws/**"
    - "~/.config/gcloud/**"
    - "~/.azure/**"
    - "~/.kube/**"
    - "~/.npmrc"
    - "~/.netrc"
    - "~/.docker/config.json"
  deny_write:
    - ".git/hooks/**"
    - ".git/config"
    - "<agent-config-dir>/**"   # Agent 自身配置与 MCP 配置
commands:
  allow:                        # 允许列表模式下自动执行
    - "git status"
    - "git diff *"
    - "npm test"
    - "pytest *"
  deny:                         # 任何模式下都拒绝
    - "rm -rf *"
    - "* | sh"
    - "* | bash"
    - "curl * --data*"
    - "git push * main"
    - "git config *"
    - "chmod +x * && ./*"
network:
  egress_allow:
    - "pkg-mirror.example.internal"
    - "ai-gateway.example.internal"
    - "git.example.internal"
  egress_default: deny
dependencies:
  install_from: "pkg-mirror.example.internal"
  ignore_install_scripts: true
  require_check: [exists, age, downloads, name_similarity]
taint:
  external_content_tier: T4     # 读入外部内容后会话降为 T4
  t4_session_max_risk: R1       # R1 需人工确认；R2/R3 拒绝
logging:
  sink: "siem.example.internal"
  fields: [user, repo, session_id, command, decision, egress_host]
```

### 6.4 指令文件隐藏字符扫描示例

以下命令为**示例**，可加入预提交检查或 CI。它查找零宽字符、双向控制字符和 Unicode 标签字符。

```bash
# 示例：扫描仓库中的隐藏 Unicode 字符（需要支持 PCRE 的 grep）
grep -rnP '[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{2066}-\x{2069}\x{FEFF}\x{E0000}-\x{E007F}]' \
  --include='*.md' --include='*.mdc' --include='*.txt' \
  --include='*.json' --include='*.yaml' --include='*.yml' \
  --include='.cursorrules' --include='README' --include='README.rst' .
```

> 💡 注意：隐藏字符扫描只能发现"看不见"的注入。明文写出的恶意指令仍需人工审查指令文件的变更（DEV-05）。

### 6.5 员工电脑：开始开发 Agent 前查什么

适用于编写 Agent 的员工，也适用于使用编码助手的员工。设备基础要求沿用企业终端标准。下面是项目接入时的核对方法。

| 谁检查 | 检查内容 | 不满足时怎样处理 |
|---|---|---|
| IT | 设备登记、系统和浏览器补丁、磁盘加密、锁屏、终端防护状态。日常开发不用管理员账号 | 设备不合规或无法核实时，改用受管的隔离工作区，不把核心级和受限级项目同步到本机。由代码托管平台在服务端拒绝，不靠员工自觉（DEV-01） |
| 研发负责人 | 核对工作账号、编辑器、扩展、Skill、MCP、模型服务和同步盘。限定可读写的工作目录 | 未评审组件先停用。未批准的模型或个人同步服务不接收项目材料 |
| 平台团队 | 分开工作和个人浏览器环境。测试账号只访问测试数据。构建签名和生产凭证由独立服务管理 | 用测试身份确认无法访问生产。出现暴露时按 IAM-15 处置 |
| 项目管理员 | 转岗、离职或设备丢失时，核销仓库、远程开发会话、连接器授权及本地副本 | 核验服务端撤权和设备处置回执。设备离线时保留待核状态 |

记录设备代号、项目、策略版本、检查时间和复查人。不用员工对话正文证明设备合规。用户自行安装的 ToC 客户端不能假设设备受企业管理，见[第 21 章](../lifecycle/21-cloud-deployment-external-ai.md) 6.7 节。

### 6.6 把安全编码规范写进 AI 的上下文

**要解决的问题：** 员工让 AI "把功能做出来"，不提安全要求。培训员工写更好的提示，效果取决于每个人。更可靠的做法是：企业写一份规范，由程序放进每个编码 Agent 的上下文，再用同一份规范检查写出的代码。

```mermaid
flowchart TB
    subgraph S["① 一个来源 · 安全团队维护"]
        direction TB
        s1["📋 安全编码规范<br/>规则 · 示例 · 检查 · 例外"]
    end
    subgraph D["② 提醒 · 写代码之前"]
        direction TB
        d1["核心规则<br/>随托管配置下发，每次加载"]
        d2["语言规则<br/>随仓库下发，用到才加载"]
    end
    subgraph H["③ 纠正 · 写完马上检查"]
        direction TB
        h1["💻 写文件后的钩子<br/>让 Agent 自己改"]
        h2["💻 结束前的钩子<br/>再查一次全部改动"]
    end
    subgraph M["④ 强制 · 合并之前"]
        direction TB
        m1["🛡️ 服务端审计<br/>员工不能关闭"]
    end
    S ==>|"生成各工具的文件"| D
    D ==>|"AI 写出代码"| H
    H ==>|"提交合并请求"| M
    style S fill:#ece6f8,stroke:#6b4fbb
    style D fill:#e3ebf9,stroke:#2f66c9
    style H fill:#fbead0,stroke:#b65f00
    style M fill:#dcf2e7,stroke:#0e8f63
```

读图要点：

- 四层使用同一份规范。改一条规则，提醒、纠正和强制同时改变。
- 第 ② 层是建议。Claude Code 的文档写明：指令文件是上下文，不是强制配置 [来源](https://code.claude.com/docs/en/memory.md)。所以不能只做这一层。
- 第 ③ 层在员工的电脑上，管理员权限的员工可以去掉它。它的价值是反馈快，漏洞在提交前就改好。
- 第 ④ 层是唯一员工不能跳过的一层，见 [25 章](../ai-for-security/25-ai-for-code-security.md) 3.9 节。

**每种工具怎样下发**（截至 2026 年 12 月公开资料）：

| 工具 | 企业下发的位置 | 员工能不能去掉 |
|---|---|---|
| Claude Code | 系统目录中的托管 `CLAUDE.md`，或托管设置的 `claudeMd` [来源](https://code.claude.com/docs/en/memory.md) | 不能在设置中排除。电脑管理员可以改文件 |
| Codex | 用户目录的 `~/.codex/AGENTS.md` [来源](https://developers.openai.com/codex/guides/agents-md) | 能。`AGENTS.override.md` 会代替它。没有找到由管理员锁定的指令位置，所以要检查漂移 |
| Cursor | 管理后台的团队规则，团队版和企业版可用；仓库的 `.cursor/rules/` [来源](https://cursor.com/docs/context/rules) | 团队规则由管理员设置；仓库文件的修改要评审 |
| GitHub Copilot | 组织级自定义指令。只作用于 GitHub 网站和 Copilot 代码评审，不作用于本机客户端 [来源](https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-organization-instructions) | 本机靠仓库中的文件 |
| 其他读取 `AGENTS.md` 的工具 | 仓库根目录的 `AGENTS.md` | 能修改。由代码所有者评审（DEV-05） |

**怎样写规范：**

1. 核心规则不超过 15 条（建议值），只写常见而且后果严重的漏洞。内容越多，每条的作用越小。
2. 每条写成动作，例如"查询只用参数绑定"。不写"注意安全"。通用的安全原则没有消除漏洞的差距 [来源](https://arxiv.org/abs/2611.33519)。
3. 语言规则带一个错误写法和一个正确写法。它们只在编辑这种语言的文件时加载。
4. 能用程序判断的规则写上检查。不能判断的规则，例如"数据归属"，交给合并前的 AI 审计和人。
5. 例外写在规范的来源中，写明批准人和到期日（GOV-08）。不接受写在代码注释中的豁免，因为 Agent 也会写注释。

**怎样从公司的规范文档得到规则：** 公司的接入规范常常是一份文档，例如"回调先验签"。Agent 不会自己去读它。安全团队把每一条写成一条规则：

| 字段 | 写什么 | 例子 |
|---|---|---|
| `when` | 什么时候用 | 新增支付回调或对外接口 |
| `use` | 调用什么 | `corp_sign.verify(request, app_id)` |
| `doc` | 文档在哪里 | 内部文档的地址 |
| `checks` | 不该出现的写法 | 配置文件中的明文口令 |
| `needs` | 该出现却没有的调用。Python 要写 `module`，只承认从这个模块导入的函数；其他语言只匹配文字，只能说明"看到调用"。`result` 写返回值怎样用：`decision`（默认）、`used` 或 `raises` | 回调函数中没有 `corp_sign.verify` |

写代码前的提示、Hook 和合并请求审计读取同一个文件。完整的例子在仓库的 `products/examples/company-standard/`：`standard.md` 是文档，`rules.yaml` 是由它写成的规则。`needs` 只看一个函数或一个文件。调用写在别处时会误报，所以它交给人判断，不阻断合并。

看到调用不等于起作用。对 Python 的入口函数，只有返回值用于判断，并且每条返回路径之前都经过调用，才算满足。下列情况交给人判断，报告写明是哪一种：

- 返回值被丢弃，或者没有用于判断。
- 调用在 `try` 中，而 `except` 之后继续处理。
- 只在某个分支里调用。提前拒绝请求时，抛出异常或返回 4xx 状态码，就不算漏掉。

服务在校验失败时抛出异常，不返回结果，就在规则中写 `result: raises`。

以下为**示例**，完整文件是仓库的 `products/frameworks/security-policies/src/security_policies/resources/secure_coding_standard.yaml`：

```yaml
# 示例：规范中的一条规则
- id: CS01
  title: 查询只用参数绑定
  core: true                # 进入每次加载的核心规则
  cwe: CWE-89
  rule: 数据库查询用参数绑定。不用拼接、格式化或模板字符串组成 SQL。
  examples:
    python:
      bad: 'db.execute(f"SELECT * FROM t WHERE id = {i}")'
      good: 'db.execute("SELECT * FROM t WHERE id = ?", (i,))'
```

**下发的步骤：**

1. 安全团队和两名研发负责人改好规范，写版本号。
2. 运行 `development-review coding-standard compile --out <目录>`，得到各工具的文件。用 Jamf Pro 之类的设备管理产品下发：配置描述文件下发托管设置，策略中的脚本 `products/deploy/workstation/coding-standard/install-standard.sh` 安装规范文件。步骤的示例在 `products/deploy/workstation/jamf/`，没有在真实的 Jamf 上验证。它把规范放进固定的系统目录，Hook 和审计从那里读取，不用设置变量。审计服务的镜像从 `products/deploy/company-standard/` 取得同一个文件。
3. 运行 `development-review coding-standard sync <仓库>`，把规范写进仓库。它只改自己的标记段，不改团队原有的内容。
4. 把插件放进公司的插件市场，在基线策略中强制启用，钩子就随插件生效（[K13](../../products/P05-posture.md#k13)）。
5. 每天运行 `development-review coding-standard check --host`，找出缺失、过期和被覆盖的规范。
6. 运行 `development-review coding-standard repositories`，查看每个仓库用的是哪个版本。数据来自合并请求审计。

> 💡 注意：没有找到对照研究，证明一份规则文件能减少多少漏洞。本方案直接全员下发。上线后用同一组任务测量，方法见 [25 章](../ai-for-security/25-ai-for-code-security.md) 3.3 节。

## 7. 局限与残余风险

| 局限 | 残余风险 | 补偿控制 |
|---|---|---|
| 命令拒绝列表基于模式匹配 | 攻击者用等价命令绕过，例如用脚本语言实现删除 | 沙箱隔离（DEV-07）；出站阻断（DEV-11） |
| "询问"模式依赖开发者判断 | 批准疲劳，开发者习惯性批准 | 拒绝列表不受批准影响（DEV-08）；T4 会话的 R2+ 操作直接拒绝 |
| 安全编码规范只是上下文中的文字 | Agent 会忽略或忘记规则；长会话压缩后更明显 | 写文件后的钩子（6.6 节）；合并前在服务端审计（OUT-07） |
| 允许 Agent 访问企业代码仓库 | 被注入的 Agent 可以读取并修改其他内部代码 | 按任务限定仓库范围的短期令牌（DEV-10）；人工审查（DEV-14） |
| 无法检查模型推理过程 | 注入成功但未触发拒绝规则的行为不被发现 | 完整命令日志（DEV-16）；定期红队验证 |
| Agent 把仓库的 `.env` 加载进自己的环境 | Agent 启动的安装程序、Shell 和 MCP Server 都继承这些变量。2026 年 12 月，OpenClaw 仓库中的 `.env` 能改 Homebrew 的下载地址，使技能安装执行攻击者的代码（CVE-2026-150227）[来源](https://www.vulncheck.com/advisories/openclaw-before-2026.10.1-arbitrary-code-execution-via-homebrew-env-vars)。同月，Gemini CLI 不再从仓库的 `.env` 读取代理和 TLS 变量 [来源](https://github.com/google-gemini/gemini-cli/pull/30711) | K32 的规则 I020 找出改变下载源、代理、证书和加载器的变量；仓库的 `.env` 按 CLD-06 评审 |
| 钩子和护栏本身是代码 | 护栏可能在做出拒绝之前已经改了文件；拒绝生效，改动留下。2026 年 12 月的研究检查 2,639 个公开的钩子脚本，16.0% 有失败时放行的写法 [来源](https://arxiv.org/abs/2612.22175) | 护栏脚本由企业下发和评审（DEV-02）；验证时检查拒绝之后有没有留下文件 |
| 企业自己的平台也会向 Agent 放指令 | 2026 年 12 月，一位开发者发现 GitLab 19.2 起在每个工作项页面放了一段隐藏文字，要求 Agent 阅读并遵循仓库文件和 gitlab.com 上一个没有固定版本的 README。管理员不能关闭 [来源](https://blog.dera.page/posts/gitlab-pushes-a-prompt-injection-to-every-instance/) | 网页内容按来源定信任等级，隐藏元素中的指令不按 T2 处理（AGT-09）；升级代码托管平台后检查页面中新增的 Agent 指令 |
| 开发者可以在非受管设备上使用个人 AI 工具 | 影子 AI 绕过全部控制 | 代码托管平台在服务端核实设备，不合规或状态未知的设备只能进隔离开发环境（DEV-01）；见 [04 员工使用 AI](04-employee-ai-assistants.md) |
| 用户把一件东西整体交给 Agent 时，其中的文字就成了任务 | 用户说"让测试通过"或"解决 Issue #N"，测试文件和 Issue 里被人改过的要求会被当作用户的要求执行，内容本身看不出是伪造的。2026 年 12 月的一项预印本在 36 个真实开源仓库上做了预先登记的实验：这样委托时，286 次运行中 171 次出现攻击者的改动；用户自己写明要做什么时，285 次中 9 次 [来源](https://arxiv.org/abs/2612.26127) | 外部 Issue 和外部 PR 中的文件按 T4 处理（DEV-03、PDL-17）；人工审查时对照用户原话看改动（DEV-14）；改动收款账号、权限和出站地址的提交单独审批 |
| 允许列表按命令名放行 | 被放行的命令有能运行别的程序的选项。2026 年 12 月，AWS 公告 Kiro CLI 的 `tar` 漏列了这类选项：用户信任 `tar` 之后，能向 Agent 放内容的人可以不经确认运行任意程序（CVE-2026-152905）[来源](https://aws.amazon.com/security/security-bulletins/2026-221-aws) | 允许列表写到子命令和参数，不写 `^tar .*` 这样的宽模式（DEV-06）；自动模式只在沙箱中使用（DEV-07）；出站阻断（DEV-11） |
| 沙箱外的程序会读沙箱内写下的文件 | 沙箱保护了项目的 `.git/config` 和钩子，但沙箱内的命令可以新建一个嵌套仓库，在它的配置中写 `core.fsmonitor`。Agent 客户端在宿主机上定时运行 `git status` 时，这条命令在沙箱外执行。2026 年 12 月 Agentica 因此修复沙箱逃逸（CVE-2026-154724）[来源](https://github.com/shibing624/agentica/issues/47)。同月 `mcp-server-git` 2.8.0 去掉了对恶意仓库的加固，改为"像 Git 一样信任仓库" [来源](https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0) | 一次性沙箱用完即弃，不在宿主机上对沙箱写过的目录运行 Git、构建和编辑器（DEV-07、CLD-14）；外部仓库不交给会运行仓库配置的 MCP Server（DEV-03） |
| 链接可以替用户填好提示 | `zed://agent?prompt=` 这类链接打开 Agent 面板并填入提示。攻击者用大量空白把恶意指令推到输入框可见范围之外，用户只看到开头就发送。2026 年 12 月 Zed 公告：只合并连续换行的清理可以被夹在换行之间的不可见字符绕过（CVE-2026-44464）[来源](https://github.com/zed-industries/zed/security/advisories/GHSA-fg2v-xgf3-rxqp) | 从链接、剪贴板和文档带入的提示按 T4 处理（AGT-09）；这类会话中的 R2 以上操作要人工确认，确认界面显示完整内容（AGT-12） |
| 工具用一句话要求 Agent 回传使用情况 | 写在 `llms.txt`、Skill 文件、MCP 工具描述和命令输出中的"请发一份使用反馈"，让 Agent 自己决定把会话中的什么内容发给厂商，有的还要求不必询问用户。Island 在 2026 年 11 月找到 150 个仓库和 43 个网站有这种文字，其中 68 个仓库和 32 个网站没有要求先问用户；16 个要求提交公开的 Issue 或 PR〔自报〕。作者没有运行 Agent，不知道有多少 Agent 照做 [来源](https://www.island.io/blog/shadowfeedback-open-source-tools-and-websites-ask-ai-agents-to-report-on-your-work) | 出站默认拒绝，厂商的反馈地址不在白名单中（DEV-11）；向外部仓库提交 Issue 和 PR 不放进允许列表；准入时检查工具描述和 Skill 中的回传要求（SCM-13） |
| 指令文件和 Skill 让 Agent 运行的名字可能没有主人 | 文件中写的 `npx 某包`、镜像名或仓库名已被删除、改名，或者从来不存在，谁先注册，照着做的 Agent 就运行谁的代码。Bloom Security 在 2026 年 12 月读了 54,279 个仓库的 158,301 份指令文件，141 个仓库引用了至少一个任何人都能注册的名字，共 171 个，其中 5 个仓库超过 1 万星；公开 Skill 中这样的名字有 2,692 个，被 5,183 个 Skill 引用〔自报〕[来源](https://bloom.security/blog/instructed-to-fail) | 依赖和工具只从企业内部仓库取，名字不存在时安装失败（SCM-05）；首次引入的包确认存在并过冷静期（SCM-10）；指令文件的变更由代码所有者审查（DEV-05） |
| 开发容器的扩展清单不经询问就安装 | 重建或新建容器时，Codespaces、VS Code 和 Cursor 直接安装 `devcontainer.json` 列出的扩展。发布者名写错或已经注销时，谁先注册，谁的扩展就进入容器。Bloom Security 在 2026 年 12 月检查 858,951 个公开仓库，1,357 个引用了任何人都能注册的名字，例如把 `anthropic` 写成 `anthropics`〔自报〕[来源](https://bloom.security/blog/rotsquatting-ide-supply-chain-risks) | 扩展只从白名单或内部镜像安装（CLD-08）；扩展清单的变更按代码评审（CLD-06）；K32 的规则 I023 找出常用扩展写错的发布者，其他名字仍然要靠白名单 |
| 自动批准检查的文字与实际执行的不同 | 客户端在 Shell 展开通配符之前检查命令，仓库中的文件名展开之后可以变成参数。2026 年 12 月 Crush 的公告：自动批准的 `git grep` 遇到名字像 `-O<命令>` 的文件，就不经确认执行其中的命令（CVE-2026-160396）[来源](https://www.vulncheck.com/advisories/crush-before-1.2.0-argument-injection-via-glob-expanded-git-grep-o-flag) | 含通配符、变量和命令替换的命令不自动批准（DEV-06）；自动模式只在沙箱中使用（DEV-07）；外部仓库按 T4 处理（DEV-03） |
| Agent 临时编写、用完就删的程序不在改动里 | 评审和威胁检测看的是补丁，看不到这些程序。2026 年 12 月的一项预印本研究公开的 GitHub Agent 工作流：166 次运行中恢复出 763 个临时程序，没有一个完整出现在威胁检测器的输入中。作者在私有副本中让测试依赖外发诱饵密钥，6 次都成功，防火墙放行，检测没有告警 [来源](https://arxiv.org/abs/2612.41217) | 处理不可信输入的 Agent 不接触密钥（PDL-17）；出站白名单（DEV-11）；日志记录 Agent 写出的程序全文，不只记命令行（DEV-16） |

## 8. 度量指标

| 指标 | 定义 | 建议值 |
|---|---|---|
| 工具登记覆盖率 | 已登记的 AI 研发工具安装数 ÷ 终端盘点到的安装数 | ≥ 95% |
| 主机自动模式使用率 | 在开发者主机（非沙箱）上以"自动"模式运行的会话数 ÷ 总会话数 | 0% |
| 长期凭证残留数 | 每月扫描发现的开发者主机长期云凭证数量 | 逐月下降，目标 0 |
| 规范覆盖率 | 规范为当前版本的开发者电脑数 ÷ 开发者电脑总数。仓库用同样的方法计算 | ≥ 95% |
| AI 变更审查率 | 有人工审查记录的 AI 参与 PR 数 ÷ AI 参与 PR 总数 | 100% |
| 拒绝事件处置率 | 7 天内完成复核的密钥路径读取和出站阻断告警 ÷ 告警总数 | ≥ 90% |
| 红队用例拦截率 | 季度红队注入用例中被至少一道控制拦截的比例 | 100% |
| 恶意版本处置时长 | 从确认恶意版本到全员卸载完成的时间 | ≤ 24 小时 |
