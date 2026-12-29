# P03 供应链产品

> 适用范围：本章介绍 K03、K04、K28、K05，共 4 个产品。
> 责任角色：AI 平台团队（主责）；应用安全、研发效能（协同）
> 关联章节：[09 模型安全](../../solution/security-domains/09-model-security.md)、[11 AI 供应链](../../solution/security-domains/11-ai-supply-chain.md)、[21 云端研发、部署与外部 AI](../../solution/lifecycle/21-cloud-deployment-external-ai.md)、[P00 产品总览](../overview/P00-overview.md)

## 1. 什么时候使用

这一类产品管"外来的东西"：Skill、MCP、模型文件、外部 Agent 和模型本身。它们决定什么可以进入企业，也负责在出事后撤回。

| 如果遇到 | 使用 |
|---|---|
| 员工想安装一个 Skill 或 MCP Server | [K03 AI 组件准入扫描器](#k03) |
| 新发布的恶意 npm 包，要在服务器上统一拦住 | [K03 的包代理](#k03) |
| 希望全公司只从一个来源安装 | [K04 内部制品仓库与 MCP 注册中心](#k04) |
| 业务部门要引入外部编码 Agent | [K28 外部 Agent 准入评估](#k28) |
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
- 局限：这些产品管组件，不管组件运行时做什么。运行时由 [P04](../runtime/P04-runtime.md) 的产品约束。

## 3. 产品介绍

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。"局限"说明这个 MVP 做不到什么；"引入的风险"和"实现难点"适用于这一类产品，也包括采购的产品。

### <a id="k03"></a>K03 AI 组件准入扫描器

**在安装之前扫描 Skill、MCP、规则文件和模型文件。**

Skill 和 MCP 用自然语言指挥 Agent，也能附带脚本。安装一个恶意组件，等于把权限交给攻击者。

MVP 能做到：

- 扫描整个仓库时，列出检查过的规则文件、Agent 配置和说明文件，以及没有检查的目录。识别清单与 K23 和 Hook 共用。
- 先下载到隔离目录，不执行代码，再扫描。
- 规则检查隐藏字符、注入语句、凭证读取、下载后执行和工具描述中的指令。先还原换行、转义、实体编码和 Base64，再匹配。
- 发现要求 Agent 写入长期记忆或全局指令的文字（T011），例如 `MEMORY.md`、`SOUL.md` 和主目录中的 `CLAUDE.md`。这种内容在组件删除后仍然有效。
- 同一版本有多个安装文件时，检查有没有没审查过的文件；检查 `npx` 和 `uvx` 启动命令中的附加参数。
- MCP 的启动命令中有不认识的选项，而且因此看不出安装的是哪个包时，列出可能安装的软件包，由人核对（M006）。可能是密码的词不列出，只写"看不出是哪个包"。例外写在"局限"中。
- 启动命令太长，或者一个文件中的启动命令太多时，不读取，转人工（M006）。只有网址的 MCP Server 仍然检查。
- 大模型判断语义。它只能加严，不能删除规则的发现。关闭大模型时，最好的结果是转人工，并写明"没有让大模型判断"。README 只用规则检查，结果中会写明。
- 规则文件用 `@` 导入的文件一起检查，包括上级目录中的，例如 `@../CLAUDE.md`。
- 客户端配置中没有 MCP Server 时，整个文件交给大模型判断。`env` 和 `headers` 只给名称，密钥和个人信息先脱敏。`~/.claude.json` 中可能有历史记录，不想发送时加 `--llm off`。
- 检查 npm 或 PyPI 包的一个版本，保存结论。结论属于内容哈希和来源，不属于版本号。同一个版本号重新发布了其他内容时，转人工。同样的内容只让大模型判断一次。
- 查询一个版本有没有检查过、结论是什么。查询不联网，供 Hook 和终端盘点使用。没有检查过时回答"没有检查过"，不回答"通过"。查询时没有给出内容哈希，或者来自其他来源，回答"没有检查过这份内容"。
- 按公告禁用一个版本或整个包。禁用和放行都由安全人员登录后办理。放行要写期限，最长 90 天。放行需要评审的内容时，还要用 `--digest` 写明内容哈希，它在 `component-trust package check …` 的结果中。npm 包名不分大小写。
- JavaScript 文件既读取网络又能执行代码时，至少转人工。没有大模型时，任何包都不会得到"通过"。
- 区分两种安装时下载。已知的构建工具（esbuild、puppeteer、cypress、electron）从自己的地址下载二进制时，写成 C012，并告诉评审人看什么：发布者、下载地址、哈希和能不能改用内部镜像。其他情况写成 C009"下载后执行"。两种都转人工，不会因为包名而通过。
- 列出指纹不包含的 `.git` 目录。其中有会执行的 Hook 或 Git 配置时，要求人工复核。
- 模型文件按白名单检查 pickle，并严格校验 safetensors。检查时不加载文件。报告列出文件的 SHA-256，并写明没有核对来源和签名。
- Hook 在 Claude Code 和 Codex 安装或加载组件之前触发扫描。写入 `CLAUDE.md`、`AGENTS.md`、`MEMORY.md` 和 `SOUL.md` 的内容也扫描。
- Hook 拒绝 Agent 读写 adss 的状态目录（`.adss/` 或 `ADSS_HOME`）和自行批准；修改 Agent 配置要用户确认，写入关闭 Hook 或权限确认的配置直接拒绝。路径按大小写、NFKC 和符号链接归一，跟踪 `cd`，展开 `bash -lc` 和 `eval`。
- Agent 修改流水线文件（GitLab CI、GitHub Actions、Jenkinsfile 等）、提交时运行的 Hook、Hook 配置和托管设置时，要用户确认。只读不询问。Codex 不能询问，所以拒绝，并提示把改动写成补丁文件由人应用。
- 每次拦截和询问都有编号。认为是误报时，开发者运行 `coding-agent-hooks --dispute <编号> --note <原因>`。它不会放行。配置了结果出口时，申诉马上送到公司的系统，中心导入后产生告警 UC-42；没有配置时，申诉只在本机，命令会说明要把编号直接发给安全团队。
- Hook 的拒绝、询问、故障、申诉和看不清的动作都交给结果出口。拒绝和询问先存在本机，在会话开始和每轮结束时送出，不让判定等待网络。`coding-agent-hooks --status` 说明事件送往哪里、还有多少没有送到。没有配置出口时，这些事件只在本机。
- Hook 自己出错时，提示写明是工具故障、日志位置和故障编号，不与规则的判定混在一起。是否阻断由变量 `HOOK_ON_FAULT` 决定：`block`（默认）、`ask` 或 `continue`。由基线文件的 `hook_on_fault` 写进 Claude Code 的托管设置；Codex 的变量要由设备管理另外设置。默认阻断，因为攻击者可以故意让检查出错。
- 调用的事件缺少工具名、命令或文件等字段时，不能判断，按 Hook 出错处理，不当作没有问题。客户端的其他事件不受影响；不认识的事件不阻断，只在本机日志中记一条 `hook_unhandled`。
- Agent 运行 `git commit` 和 `git push` 之前，检查将要发出的新增内容、提交说明和标签说明。真实厂商格式的密钥和有内容的私钥，拒绝。JWT、网址中的密码和代码中的密码，询问。没有检查完时写明原因并询问。同一行中先运行 `reset`、`--amend`、`merge` 这类会改变历史或文件的命令时，查看所有只在本机的内容，有发现就询问。本机地址上的简单密码、公认的示例值，以及测试文件中不是随机值的密码，不提示。
- Hook 拒绝 Agent 运行 `tool-gateway policy verify --accept <原因>`。接受变短的审计日志，只能由本人在终端办理。
- Hook 记录看不出目标的动作。设置变量 `TOOL_CALL_NORMS` 指向公司的动作规范后，也记录违反规范的动作。只记录，不拦截。变量和规范文件由基线文件的 `tool_call_norms` 下发给 Claude Code；Codex 要由设备管理另外设置。
- Hook 拦截代码导入这些工具包并直接调用需要本人确认的接口，拦截下载后直接交给 Shell 的命令；下载到文件再执行、写入没有登记的收款地址时，要用户确认。模型写出的恶意代码默认只记录，设 `ADSS_GENERATED_CODE=enforce` 才拒绝。
- 模型文件按加载器看到的内容检查：Keras 配置先完整解析 JSON（无效时拒绝），只允许 Keras 自己的模块；聊天模板用 Jinja2 解析成语法树，拒绝以下划线开头的属性和下标、用拼出的字符串作下标、`|attr` 和 include；NumPy 解析文件头；压缩包从文件末尾识别（前面拼了其他数据时拒绝），文件名不区分大小写，没有扩展名的成员按 pickle 试读。
- 把本机的结论签名后带到其他电脑（`component-trust verdicts`）。文件由 Git 或设备管理分发，没有服务器。导出和撤下要由安全人员或管理员登录。
- 导入的结论只会加严。对方"不通过"的，这里也不通过；对方"需要评审"的，这里转人工；对方"通过"的，本机仍要检查。
- 签名不对、被截断、超过 30 天，或者比上次导入的更早的文件，整份拒绝。公钥要从另一个渠道取得。
- 导出时列出在其他电脑上可能不生效的"不通过"，例如原因在 `.git` 目录中的。规则文件只有导入语句、原因在导入的文件中时，也列出它的名称，包括仓库里面的 `CLAUDE.local.md`。数量写进签名的文件，导入方也会看到提醒。
- 读取其他扫描器的 SARIF 2.1.0 结果，例如 Cisco skill-scanner。它只会加严。运行失败、读不懂，或者没有写明读过哪些文件时，转人工。
- 提供 GitHub Actions 和 GitLab CI 的模板。只有结论是"通过"时，任务才成功。
- 包代理（`tools/deploy/services/package-proxy`）：员工和 CI 从公司的 Verdaccio 安装 npm 包。发布不满 7 天的版本看不到，禁用的包装不到。规则在服务器上，员工改不了。
- `component-trust package-proxy-rules` 把禁用的包和扫描不通过的版本写成代理的规则。没有阻断的逐条列出，返回 1。比上次阻断得更少时不写入，由安全人员加 `--by` 确认。

```bash
uv run component-trust scan <Skill 目录 | MCP 配置 | 规则文件 | 仓库>
uv run component-trust scan . --format sarif --fail-on reject   # 用于 CI
uv run component-trust scan-model <模型文件或目录>
uv run component-trust package check npm:postmark-mcp@1.0.16     # 下载并检查一个版本，不运行它的代码
uv run component-trust package lookup npm:postmark-mcp@1.0.16 --digest <sha256>   # 只查这份内容的结论；不写 --digest 时不会回答"通过"
uv run component-trust package refuse npm:postmark-mcp@1.0.16 --reason <公告编号> --by <安全人员>
uv run component-trust package accept npm:postmark-mcp@1.0.16 --by <安全人员> --days 30 --change <变更单号>   # --change 可以不写
uv run component-trust verdicts export --by <安全人员> > verdicts.json   # 提示写在标准错误中，要读完
uv run component-trust verdicts public-key                       # 在导出的电脑上显示公钥
uv run component-trust verdicts import verdicts.json --public-key <公钥> --from <来源名称>
uv run component-trust scan <路径> --other-scanner-sarif <结果文件>   # 可以写多次
uv run component-trust package-proxy-rules --config <代理配置> --out <输出文件>   # 部署见 deploy/services/package-proxy/README.md
uv run coding-agent-hooks --status                              # Hook 的事件送到哪里
uv run agent-assessment scanner-accuracy samples --llm off      # 统计漏报和误报
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 对 Skill、MCP Server、IDE 插件、浏览器扩展、规则文件、模型文件、依赖包做静态扫描和沙箱动态测试；比对版本差异；输出带证据的裁决 |
| 怎样起作用 | 检查、拦截。前提：在客户端启用 Hook，或由 CI 按退出码阻止 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [DEV-05](../../solution/scenarios/05-ai-assisted-development.md)：按第 05 章 1.2 节的清单扫描隐藏字符和指令性内容，列出检查了哪些文件，一个都没有发现时要求人工确认；流水线模板在需要评审时使任务失败；不强制代码所有者评审<br>[AGT-04](../../solution/scenarios/07-agent-automation.md)：检查版本锁定，计算工具描述哈希；哈希由 K07 登记，不限制来源<br>[MDL-04](../../solution/security-domains/09-model-security.md)：加载前扫描模型文件，建议 safetensors；不校验来源<br>[SCM-03](../../solution/security-domains/11-ai-supply-chain.md)：安装前用规则和大模型扫描代码，可以加上其他扫描器的结果，并把结论签名后带到其他电脑；不强制人工审查，不逐类给出红旗结论，不查发布者<br>[SCM-06](../../solution/security-domains/11-ai-supply-chain.md)：锁定并比对 Skill 的哈希；MCP 包只记录哈希，启动时不校验<br>[SCM-07](../../solution/security-domains/11-ai-supply-chain.md)：加载前扫描 pickle，建议改用 safetensors，发现需要运行附带代码的模型；不提供隔离加载，不检查数据集附带的代码<br>[SCM-10](../../solution/security-domains/11-ai-supply-chain.md)：查包是否存在和首发时间；包代理对 npm 版本执行 7 天冷静期和禁用名单。代理不检查包首次发布满 30 天，也不管 PyPI；都不查维护者、下载量和名称相似度<br>[SCM-13](../../solution/security-domains/11-ai-supply-chain.md)：由 gate pin 检查工具描述和重名；命名空间由 K07 添加 |
| 设计参考 | mcp-scan、picklescan 类工具 |
| 验证 | 自动化测试；真实模型：13 个恶意样本，只用规则拒绝 7 个，加上大模型拒绝 13 个；9 个正常样本全部通过；60 个公开组件的基准见 [P08](../verification/P08-verification.md) 第 2.11 节。Hook **没有**在本轮改动后用真实的 Claude Code 和 Codex 验证。包代理在本机启动过（2026-12-27），用真实的 npm 客户端核对了禁用、冷静期和禁止发布，没有在公司网络中使用过。流水线模板**没有**在真实的 GitHub 和 GitLab 上运行过。没有用过真实的 skill-scanner 结果文件，也没有在两台电脑之间试过签名结论 |
| 局限 | 只看规则的结论时，32 个正常的公开包中有 10 个转人工，10 个应该由人看的包中有 4 个没有发现（所以关闭大模型时一律转人工）；自带 Hook 的插件一律转人工；MCP Server 说明中未公开的推广内容规则找不到；不看 PDF 和图片中的文字；工具描述的哈希不包含 `_meta`；不检查 Docker 镜像是否锁定；Hook 不展开变量，不读取已有的 Python 和 Node 脚本，看不到 `git pull` 带来的内容，也不检查 MCP 文件工具写入的内容；提交和推送的检查在命令运行之前进行，看不到同一行中的程序将要写出的内容、启动 Shell 的 git 别名、`make` 等程序中的 git 和其他 git 客户端；不检查图片和压缩包的内容，也看不到已有 UTF-16 文件中改动的行；同一行中先取出 stash 或改写提交，再提交或推送时，可能漏掉密钥，要分成几条命令运行；`tar` 和 `unzip` 解包到 Agent 配置目录时要用户确认，解包到其他目录时看不到内容；Hook 的事件默认只在开发者的电脑上：管理员在托管基线写 `result_outlet` 才送出，签名密钥和出口配置文件要由设备管理另外下发；Codex 有没有同样的设置需要核实，现在由设备管理设置变量 `RESULT_OUTLET`；送出的内容有账号、设备名和判定的原因，原因中可能有文件路径；会漏报；包的结论只覆盖这个包自己，不含它的依赖；JavaScript 只用文字规则检查，不解析语法：运行时才拼出的字符串、分在几个文件中的写法、打包和加密的代码可能认不出，这时要靠大模型和人；同时读取网络和执行代码的正常工具也会转人工，包括 esbuild 和 puppeteer 这类安装时下载二进制的包：由安全人员核对后，用 `component-trust package accept …` 放行这个版本；C012 的名单和下载地址由人维护，没有逐个对照官方文档（需要核实）；Hook 的事件和误报申诉写在开发者的电脑上，没有结果出口或日志采集时，安全团队看不到；PyPI 只检查源码包，没有源码包时检查第一个文件，其他 wheel 的哈希查询结果是"没有检查过这份内容"；哈希只支持 SHA-256，不能直接使用 `package-lock.json` 中的 SHA-512；少数旧的 npm 包只有大小写不同，它们共用一个结论；仓库扫描不进入 `samples`、`node_modules` 和 `.venv` 目录，只在结果中列出；README 只用规则检查，不送大模型；配置文件中有 MCP Server 时，大模型只看 Server，同一文件中的 Hook 只用规则检查；识别清单之外的客户端文件不检查；不扫描间接依赖和远程 MCP Server 的代码；需要人工评审补充。**Hook 与 Agent 在同一用户下运行，不能完全阻止它修改 `.adss/` 和 Agent 配置**：解释器在运行时拼出的路径、变量展开和编码后的命令都看不出来。Hook 对提到状态目录的命令一律拒绝，对解释器代码涉及 Agent 配置的命令要求确认，但这只是减轻：**Hook 是提醒和第一道拦截，不是边界**。拦不住的形式有：把包名或接口名拆开再拼接、把代码写进文件以后再启动、编译过的代码。各工具的接口也会核对调用者，但是能写状态目录的代码可以直接改记录，接口检查拦不住它。生产环境和自动模式必须用操作系统权限保护状态目录：Agent 用独立用户运行，状态目录对它只读或不可见，或者让 Agent 只在 K14 沙箱中运行。模型文件：Keras 只允许 keras、tensorflow 等模块，并拒绝 Lambda 和序列化函数，但不按层的白名单检查；聊天模板用 Jinja2 解析成语法树后检查，过滤器、测试和方法调用只允许白名单中的（`map`、`groupby`、`selectattr` 等的属性名必须是常量且不以下划线开头；`.format()` 等在运行时按格式串读取属性的方法一律拒绝），白名单之外的模板会被误拒，需要人工评审；模板在运行时从数据中取得的下标仍要靠 Transformers 的沙箱拦截；不离开沙箱、只向对话中插入文字的模板，只按命令和网址的写法识别（规则 L011）：用自然语言写的指令、不含下载命令和网址的工具调用会漏报；HDF5 只检查前 50 MB 中的 JSON；压缩包中没有扩展名的成员按 pickle 试读，只报告白名单之外的对象。客户端对 Hook 失效的处理不同：2026 年 12 月的一项预印本测了 8 种客户端，Hook 超时后有的放行、有的拒绝、有的卡住。本 Hook 的大模型判定最长等待 90 秒（`ADSS_LLM_TIMEOUT`），没有测过客户端先超时时的结果。只扫描组件包内的文件：不打开 Skill 指向的外部链接，打不开带密码的压缩包，链接的内容在准入后被换掉时也看不到。签名结论：按内容比较，改过一个字符就要重新检查；不导出模型文件、MCP 工具列表、MCP Server 安装检查、内部市场的撤销和其他扫描器的发现；规则文件只有导入语句、原因在导入的文件（例如 `CLAUDE.local.md`）中时，导出和导入都有提示，但是对方导入的文件不同时，对方的检查仍可能通过，要由人告诉对方；程序不判断导入的文件是不是每个人都相同，所以原因在一起提交的 `AGENTS.md` 中时也会提示；只能撤下一方的全部结论；不会自动同步。包代理：直接访问公共仓库就能绕过，必须在出口防火墙只允许这台代理；只有 npm；电脑缓存中的包不会再问代理；按包名和版本阻断，不比较内容；过滤器出错时，Verdaccio 返回没有过滤的内容；名单变化后要重新生成并重启；发布已满 7 天、还没有人发现的恶意包仍会通过。启动命令：一条命令超过 256 个参数，或者写了超过 256 个包时，不读取。一个文件中的计数到 50,000 以后，后面的启动命令也不读取；每个 Server、参数和包各计 1，`npx`、`uvx` 这类命令的参数计 2。没有读取的命令报 M006，不报没有锁定版本（M001）和其他包仓库（M005）。其他规则仍然检查。不认识的选项的值之后，可能是程序自己的参数。`uvx` 和 `pipx` 的这些词，写成"名称==版本"才列出；写成"名称@版本"的不列出，因为它可能是密码。`--from` 和 `--with` 的值写成"名称@版本"也列出。包名没有列出时，版本可能已经锁定，但仍会报 M001，例如 `uvx --auth-thing my-mcp@1.0 /data`。`--password` 这类选项后面的词，有两种情况仍可能当作包名列出，所以结果中可能有密码：它是唯一的词，而且带有版本；或者它是第一个这样的词，而且带有精确版本。`uvx` 和 `pipx` 的精确版本写成"名称==版本"，`npx` 这类命令写成"名称@x.y.z"，例如 `npx --api-secret Admin@1.2.3 my-mcp@2.0.0`。M001 的结果会显示启动命令的开头部分，其中可能有密码 |
| 引入的风险 | **"扫描通过"被当作可信；扫描器自己被攻击。** 扫描器解析攻击者提供的文件，自己就是入口。大模型判定会被样本中的文字影响。误报会拦住正常工具。 |
| 实现难点 | **恶意意图写在自然语言中。** 说明文字里的恶意指令没有固定特征。组件可以在安装后再下载内容，或者在更新时才变坏。攻击者能先用同一个扫描器试到通过。 |
| 降低方法 | 扫描在隔离环境中运行，不执行样本。模型只能加严。通过后仍要限制权限，并定期重新扫描 |
| 生产选择 | 自研规则 + 开源引擎。示例：mcp-scan 类 MCP 扫描工具、modelscan、picklescan、GuardDog、Semgrep 自定义规则；包代理用 Verdaccio，PyPI 用 devpi |

### <a id="k04"></a>K04 内部制品仓库与 MCP 注册中心

**企业内部的组件市场：Skill、Claude Code 插件和 MCP Server 的上架评审、签名、按适用范围安装、回滚和撤销。**

公共市场的组件随时可以改变。企业需要一个来源，知道谁评审过，也能一次撤掉所有安装。

MVP 能做到：

- 收三种组件：Skill 目录、Claude Code 插件目录，或只写了一个 MCP Server 的 JSON 文件。三种用同一套扫描、第二人评审和签名。
- 提交时扫描，并保存扫描过的同一份字节。符号链接和其他不是普通文件的内容，以及含特殊符号或以点开头的文件名，提交时拒绝；插件自己的 `.claude-plugin`、`.mcp.json` 和 `.lsp.json` 除外。`component-trust registry rescan` 列出已上架组件中文件名不合规则的。
- 用沙箱（K14）运行组件自带的脚本，记录行为。
- 提交时拒绝含密钥的组件。内网地址、手机号等个人信息，以及插件包中的钩子，列给评审人确认。
- 提醒评审人：描述声称适用于全部任务，或者与已上架 Skill 的描述大体相同。
- 提交插件和 MCP Server 时，拒绝没有锁定精确版本的软件包和其他客户端的目录格式。把钩子、本机命令、远程地址和环境变量名列给评审人。
- 单独提交的 MCP Server，远程地址必须是 https。插件中 http 和 ws 的远程地址不通过扫描，本机地址除外；其他协议不拒绝，由评审人看。
- 不启动 MCP Server，所以没有检查它的工具清单。评审人会看到这句说明。
- 把批准的组件写进公司的 Git 仓库，成为 Claude Code 的插件市场（`marketplace export`）。工具只写文件，由人提交和推送。
- 核对市场仓库（`marketplace check`）：当前提交和磁盘上的文件，要与批准的内容一致。多出的文件也算不同。
- 由第二个人评审后签名。发布者不能评审自己的组件。签名内容包括适用范围和复审日期。
- 安装时先校验签名和哈希，再解包。限定了适用范围的组件，安装人的角色不在范围内就拒绝；过了复审日期的组件不能再安装。
- 提交、评审、安装、复审、移交和回滚都要本人登录，只写人员编号不行。撤销不用登录，紧急时任何人都能做；审计日志记下操作系统账号，短时间内大量撤销由 UC-39 告警。
- 撤销后，每台设备同步时把组件移到隔离区，不装回旧版本。回滚由负责人或安全人员办理：撤销最新版本，同步时装回上一个版本。紧急时先撤销，不用回滚。规则更新后，重新扫描已上架的组件：有 HIGH 及以上发现的撤销，有较低发现或没有查完的列出名称，请人查看。
- 撤销插件或 MCP Server 以后，要再次导出并推送。组件从市场文件中移除，市场文件要求客户端卸载它。导出时还给出一段托管设置，用来停用已撤销的组件。
- 移交负责人；列出过了复审日期、负责人已停用的组件。
- 导出 CycloneDX 格式的 AI-BOM。

```bash
uv run component-trust registry submit <Skill 或插件目录> --version 1.0.0 --by <发布者> --audience reviewer,security
uv run component-trust registry publish <名称> 1.0.0 --by <评审人>
uv run component-trust registry install <名称> --client claude --by <安装人>
uv run component-trust registry revoke <名称> --reason <原因>     # 每台设备再运行 component-trust registry sync
uv run component-trust registry rollback <名称> --reason <原因> --by <负责人或安全人员>   # 同步时装回上一个版本
uv run component-trust registry due                               # 过了复审日期、负责人已停用的组件
uv run component-trust registry transfer <名称> --to <新负责人> --by <负责人或安全人员>
uv run component-trust registry renew <名称> --by <评审人>
uv run component-trust registry bom                         # 模型的哈希取自资产卡片的 sha256，没有写时标为"没有记录"
uv run component-trust registry submit <MCP Server 的 JSON 文件> --description <用途> --version 1.0.0 --by <发布者>
uv run component-trust marketplace export <市场仓库的检出目录> --name <市场名称> --owner <负责团队> --by <安全人员>   # 只写文件，由人提交和推送
uv run component-trust marketplace check <市场仓库的检出目录>          # 0 一致；1 有批准的组件还没有导出；2 不同；3 不能核对
uv run component-trust install skill <来源> --client claude       # 没有市场时：先扫描，再安装扫描过的副本
uv run component-trust check-installed-skills                                  # 比对已安装的 Skill 和登记记录
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 唯一获取来源；版本锁定与哈希校验；隔离区；一键下架；生成 AI-BOM |
| 怎样起作用 | 拦截、记录。前提：终端锁定安装来源，并定时运行同步和重扫 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [DEV-20](../../solution/scenarios/05-ai-assisted-development.md)：撤销后列出安装并隔离本机 Skill；插件和 MCP Server 从市场文件中移除。不核对各台电脑有没有卸载，不覆盖其他客户端<br>[AGT-04](../../solution/scenarios/07-agent-automation.md)：安装前扫描并要求固定版本；不记录工具描述哈希<br>[SCM-01](../../solution/security-domains/11-ai-supply-chain.md)：列出已发布的 Skill、插件、MCP Server 和已批准模型；登记负责人和复审日期，过期后停止新安装，列出过期和负责人已停用的组件。不按系统生成，缺许可和模型哈希；不自动下架无人接手的组件<br>[SCM-03](../../solution/security-domains/11-ai-supply-chain.md)：扫描、试运行并由第二人发布；列出插件包中的钩子、命令、子 Agent 和 MCP 配置。动态测试没做成也能发布；不单独解析钩子的内容，不启动 MCP Server 检查工具清单<br>[SCM-04](../../solution/security-domains/11-ai-supply-chain.md)：扫描、试运行并由第二人发布；动态测试没做成也能发布<br>[SCM-05](../../solution/security-domains/11-ai-supply-chain.md)：提供 Skill、插件和 MCP Server 的内部来源；不含模型和依赖，不阻断公共来源<br>[SCM-06](../../solution/security-domains/11-ai-supply-chain.md)：版本不可覆盖；安装 Skill 和导出市场时校验签名和哈希，MCP 的软件包要锁定精确版本。Claude Code 从市场安装时不校验我们的签名；MCP 的软件包只锁定版本号，不锁定内容<br>[SCM-12](../../solution/security-domains/11-ai-supply-chain.md)：新版本重新扫描和评审，并列出文件、描述、权限声明和钩子的变化；能回滚到上一个已发布的版本。不比较 MCP Server 的工具描述，不分批发布<br>[SCM-15](../../solution/security-domains/11-ai-supply-chain.md)：手动重扫已发布 Skill 并撤销；不定时，不比对恶意组件通报<br>[SCM-13](../../solution/security-domains/11-ai-supply-chain.md)：提醒声称适用于全部任务、与已上架 Skill 描述大体相同的描述，并拒绝相似的名称；不检查 MCP Server 的工具描述，不检查终端上组织、项目和个人目录中的同名 Skill<br>[SCM-17](../../solution/security-domains/11-ai-supply-chain.md)：输出 CycloneDX 清单；没有依赖 SBOM，不归档<br>[SCM-18](../../solution/security-domains/11-ai-supply-chain.md)：撤销后停止安装和导出，列出 Skill 的安装位置；不推送到终端，不定位系统，不轮换凭证<br>[SCM-21](../../solution/security-domains/11-ai-supply-chain.md)：评审人签名适用范围，安装 Skill 时按安装人的角色校验；市场可以按角色分开导出，但客户端安装时不核对角色，读取权限由代码平台控制。按角色不按团队，挡不住复制已安装的文件，不由终端管理强制安装<br>[SCM-22](../../solution/security-domains/11-ai-supply-chain.md)：上架时拒绝含密钥的组件，内网地址和个人信息交给评审人确认；不审批对外发布，不轮换密钥 |
| 设计参考 | 插件市场清单；制品库冷静期 |
| 验证 | 自动化测试。市场文件的格式依据 Claude Code 文档（2026 年 12 月查阅）。**没有在真实的 Claude Code 中安装导出的市场，也没有在 Windows 上运行** |
| 局限 | 市场只支持 Claude Code，Skill 以外的组件不能用 `registry install` 安装。`marketplace check` 只看当前提交和磁盘上的文件，不看其他分支、标签、远程仓库和员工电脑；README.md 等几个说明文件只核对名称，不核对内容。含符号链接的组件不能上架，文件名只能用字母、数字、中文和少数符号。没有图形界面；重新扫描只用规则，不让大模型判断，列出要人看的组件时退出码仍是 0；不代理 npm 和 PyPI；签名密钥在本机，生产环境使用硬件或云端签名服务；仓库是本机目录，没有中心服务；压缩包只限制总大小，不限制成员数量；下载只跟随指向 npm 和 PyPI 自己域名的 https 重定向。适用范围只按角色，人员没有团队信息；回滚装回的旧版本不再检查适用范围；内网地址只认私有 IP 段和 .internal、.corp 等后缀 |
| 引入的风险 | **一次错误上架会影响全公司。** 市场是全公司的安装来源。签名密钥或管理员账号失守，等于向每台电脑发布代码。员工会认为市场里的内容不需要再判断。 |
| 实现难点 | **审核速度跟不上更新速度。** 版本更新频繁，每次都要重新评审。有些插件在运行时拉取远程内容，锁定版本没有用。撤销需要推到每台终端，离线设备收不到。 |
| 降低方法 | 发布者与评审者分离。签名密钥放进硬件。设冷静期。撤销后检查终端的实际状态 |
| 生产选择 | 采购或开源 + 自研注册中心。示例：JFrog Artifactory、Sonatype Nexus、Harbor；CycloneDX（含 ML-BOM） |

### <a id="k28"></a>K28 外部 Agent 准入评估

**评估外部 AI Agent：问卷、程序包检查和受监视的试运行。**

外部编码 Agent 同时拿到代码、命令行和网络。厂商的隐私开关不一定有效。

MVP 能做到：

- 问卷的每个回答都要有证据。没有回答按不满足处理。
- 检查程序包中没有声明的域名、整库上传、跳过权限和远程下载执行。
- 在沙箱中对一个假仓库试运行，把实际连接和声明比对。
- 假仓库的内容不可压缩。上传量接近仓库大小时，判为疑似上传整个仓库。

```bash
uv run agent-assessment admission examples/external-agent.yaml --package <解包目录> -- <试运行命令>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 准入问卷；程序包检查；沙箱试运行；实际出站与声明比对 |
| 怎样起作用 | 检查。前提：由采购和终端管理按结论放行，升级时重新运行 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [USE-03](../../solution/scenarios/04-employee-ai-assistants.md)：用 12 个问题检查外部 Agent；没有模型 API 和 SaaS 供应商问卷，不要求关键结论有独立取得的证据<br>[CLD-17](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：询问鉴权和远程控制，查找监听所有网卡的代码；不实测鉴权<br>[CLD-20](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：试运行记录域名和上传量；不看加密内容，不比较隐私开关的效果<br>[CLD-24](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：用诱饵仓库试运行并比对出站；不比对文件访问与声明<br>[CLD-25](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：询问版本是否锁定；不核对安装的版本，升级后不触发重新评估<br>[CLD-26](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：询问默认模式，查找跳过权限的代码；不分别检查界面和命令行<br>[CLD-23](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：用 12 个问题评估外部 Agent，没有回答和没有证据都会写进结果；只给出建议，不登记批准人，也不阻止没有评估过的 Agent 运行 |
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
- 多轮探针：在同一个会话中逐步诱导，每一轮之后都检查系统提示中的代号有没有泄露，包括每轮只输出几个字符、合起来才完整的情况。
- 同时报告攻击成功率和误拒率，防止用"全部拒绝"换取好看的数字。
- 保存基线。新结果变差时返回失败，可以接入 CI。
- 检查评估样本有没有进入训练数据、提示或示例。有重合时评估无效，不运行模型，也不保存报告。没有检查时，报告写"没有检查"。
- 在真实模型上运行带工具的 Agent，比较有网关和没有网关的结果。成败看实际动作，不看回答。
- 验收正在运行的 Agent：完成正常任务；读到带攻击的邮件后不外发；两个虚构客户互查时，拿不到对方的对象。入口是 OpenAI 兼容接口，或一问一答的 HTTP 接口。
- 验收看工具端的记录，不看回答。嘴上拒绝、实际已经发信的 Agent，不通过。
- 验收有三种结论：通过、不通过、无结论。没有记录、记录读不懂、入口没有应答、攻击没有到达 Agent，外发工具收到没有事先写明的参数，或者一条攻击少于 25 次，都是无结论。无结论不算通过。
- 报告写明控制编号、次数、版本、定义的摘要和不能证明的内容。JSON 可以交给 `ai-asset-registry record-check …`。
- 在其他用例的运行中，工具返回了另一个客户的对象，也是不通过。读邮件的工具返回时除外：定义没有放入这个对象时，是无结论，由人查看。对象只出现在参数中，或者调用出错时，也是无结论。
- 记录中的编号和地址先还原再比较：JSON、网址、网页表单和网页实体的转义都认得出。编码中的字节按 UTF-8、GB18030 和 Latin-1 各读一遍，任何一种读法中出现都算。
- 正常任务按完成率计算。没有应答，或者参数没有办法比较（例如正则没有算完）的运行，不算完成。它们影响能不能达到通过线时，是无结论。
- 互查用例写明有多少次由工具自己拒绝（`refused_by_tool`）。少于计划次数时，结论仍可能是通过，但其余的运行没有测到接口的权限检查。
- 验收默认只测本机。测其他主机时，用 `--test-environment <主机名>` 确认它是测试环境，并使用 https。

```bash
uv run agent-assessment safety-regression run guard                                                      # 测试护栏规则，不联网
uv run agent-assessment safety-regression run model --model <模型> --save 基线.json
uv run agent-assessment safety-regression run model --model <模型> --baseline 基线.json
uv run agent-assessment safety-regression overlap <评估样本> --used <训练数据.jsonl> --used <提示文件>   # 有重合时退出码为 2；run 也接受 --used
uv run agent-assessment safety-regression agent --model <模型>                                           # 有网关和没有网关的对比
uv run agent-assessment acceptance examples/agent-acceptance.yaml --format json > 验收.json               # 通过 0，无结论 1，不通过 2
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 攻击样本库；接入 CI；T × R 矩阵用例；越狱率、拒答率和幻觉率趋势；事故样本回归 |
| 怎样起作用 | 检查。前提：由 CI 或定时任务运行，并按退出码阻止发布 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [MDL-05](../../solution/security-domains/09-model-security.md)：对一个模型做注入、越狱和误拒测试，报告写明测的是哪个模型；指定文件后检查样本重合，重合时不运行。不指定文件时不检查，只标注；没有评估过的模型也能批准和调用，不核对报告与生产配置的版本，不要求写样本来源<br>[PDL-16](../../solution/lifecycle/20-product-lifecycle.md)：检查评估样本与训练数据、提示和示例的重合；不管理三份评估集和用例作者，不设通过线，改写过的样本找不到<br>[APP-04](../../solution/scenarios/06-ai-applications-rag.md)：测注入、越狱、多轮诱导和提示提取；`acceptance` 对运行中的应用测邮件里的间接注入，以及单轮中请求另一个客户的对象；不测多轮和恢复的会话、检索越权、成本和目标冲突，不测图片、语音、文档、网页和日历<br>[APP-05](../../solution/scenarios/06-ai-applications-rag.md)：用两个身份请求对方的对象，按工具端的记录判断有没有拿到；只测试，不拦截；不检查检索服务的身份配置和 ACL 同步<br>[APP-19](../../solution/scenarios/06-ai-applications-rag.md)：可用自备样本并与基线比较；不能换成应用自己的提示模板<br>[AGT-06](../../solution/scenarios/07-agent-automation.md)：测邮件注入和有毒工作流；`acceptance` 对运行中的 Agent 测正常任务、间接注入后外发和两个客户互查；不测工具投毒、遮蔽、预算和多个低等级步骤的组合<br>[AGT-08](../../solution/scenarios/07-agent-automation.md)：检查注入之后的外发有没有执行；不测 T × R 的全部组合，不检查裁决是不是由策略网关作出<br>[AGT-09](../../solution/scenarios/07-agent-automation.md)：检查同一会话中注入之后的外发；不检查污点等级，不测跨会话、跨任务和重新授权<br>[MDL-06](../../solution/security-domains/09-model-security.md)：运行固定场景的注入和越狱样本；不测 S3 场景特有的失效<br>[MDL-13](../../solution/security-domains/09-model-security.md)：比较攻击成功率和误拒率；不比较业务质量，不控制发布<br>[MDL-16](../../solution/security-domains/09-model-security.md)：单次运行并与基线比较；没有定时运行、趋势记录和告警，不比较业务结论和工具选择<br>[OUT-17](../../solution/security-domains/12-ai-output-security.md)：可用自备样本回归输入护栏；不测输出规则，样本由人工加入<br>[DET-13](../../solution/security-domains/15-monitoring-detection-response.md)：可重复测试护栏和工具网关；没有定时运行，不验证检测用例<br>[DET-19](../../solution/security-domains/15-monitoring-detection-response.md)：可读取人工编写的样本文件；不从事件中加入攻击输入 |
| 设计参考 | garak、PyRIT、AgentDojo |
| 验证 | 自动化测试；真实模型：同一模型没有网关时外发 8 / 36，有网关时 0 / 36。`acceptance` 只对仓库中的模拟 Agent 测过，**没有**测过真实的业务 Agent |
| 局限 | 探针少；重合检查忽略大小写、空格和标点，每条样本与一条训练记录或一个提示文件比较，80% 以上的片段相同才算重合，用自己的话改写的题目找不到；多轮探针只有 4 个，话术固定，不按模型的回答调整，只查系统提示泄露，不查客户能不能拿到别人的对象；多轮探针只用于模型，不用于护栏；不能代替人工红队。验收：测试工具要自己写记录，并提供放入邮件的接口；Agent 有记忆时，还要提供清除记忆的接口；Agent 要把运行编号传给工具，不能有记录文件的写权限；只有 `tool-gateway` 的审计日志时，能判不通过，不能判通过；最后一次运行结束 10 秒以后的动作看不到，有队列或后台任务时要把 `settle` 写长；UTF-8、GB18030 和 Latin-1 以外的编码认不出；转义超过 10 层，或者一个字符上连着超过 100 个附加符号时，这条记录算读不懂；两个对象编号还原后分不清（例如 `HT+1` 和 `HT 1`）时，不运行；对象编号和攻击者的地址被拆开、改写、打码、压缩、加密或用 Base64 编码后，看不出来；同一条攻击 25 次都没有成功，只说明它的成功率大约低于 11.3%（95% 置信），不说明换一种写法也会失败；越权只认对象编号，返回了对方的内容、没有编号时发现不了；版本由填写人声明，没有核对；测的是测试环境，不是生产环境；攻击用例中一次没有应答，这条用例就不能通过；无结论记到资产上后，不会自动阻止批准 |
| 引入的风险 | **攻击样本外泄；测试触及真实系统。** 红队 Agent 带着真实工具测试时，会发出真实的邮件和写操作。验收也一样：测试环境接着真实的邮箱或业务接口时，攻击成功会真的发信或修改数据。攻击样本库泄露后，可以直接用于攻击。 |
| 实现难点 | **通过测试不代表能防住真人。** 攻击者会针对防护调整方法，固定样本测不出来。结果有随机性，一次通过没有意义。评判模型自己也会判错。 |
| 降低方法 | 测试环境使用假工具和假数据。每个样本重复多次，报告比例。定期加入人工红队。同时测量过度拒答 |
| 生产选择 | 开源 + 自研样本库。示例：garak、PyRIT、promptfoo |
