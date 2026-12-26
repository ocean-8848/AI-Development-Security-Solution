# P05 基线、部署与配置检查产品

> 适用范围：本章介绍 K13、K30、K31、K32、K26、K27、K29，共 7 个产品。
> 责任角色：基础设施团队（主责）；研发效能、IT 运维、低代码平台负责人（协同）
> 关联章节：[04 员工使用 AI](../chapters/04-employee-ai-assistants.md)、[05 AI 辅助研发](../chapters/05-ai-assisted-development.md)、[21 云端研发、部署与外部 AI](../chapters/21-cloud-deployment-external-ai.md)、[P00 产品总览](P00-overview.md)

## 1. 什么时候使用

这一类产品不在调用路径上。它们读配置、生成策略，或在环境中实测。多数可以直接放进流水线，适合最先试用。

| 如果遇到 | 使用 |
|---|---|
| 开发者各自配置编码 Agent | [K13 研发 Agent 基线管理](#k13)、[K31 Agent 运行环境体检](#k31) |
| 员工用个人账号访问 AI | [K30 AI 账号与浏览器管控](#k30) |
| 使用云 IDE 或 CI 中的 AI Agent | [K32 云端研发环境检查](#k32) |
| 准备部署推理服务、向量库或 Agent | [K26 AI 部署与行为基线检查](#k26) |
| 业务部门用 Dify 或 n8n 搭建流程 | [K27 工作流编排审计](#k27) |
| 使用 LiteLLM、One API 等自建网关 | [K29 AI 网关配置审计](#k29) |

> 🎯 打个比方：这一类产品像房屋验收：对着清单检查电路、门锁和水管。类比的局限：房屋交付后电路不会自己改变，云配置会，所以要定期重新检查。

## 2. 产品怎样协作

```mermaid
flowchart TB
    subgraph A["① 终端和账号 · 员工与开发者"]
        direction TB
        a1["K13 研发 Agent 基线<br/>一份策略，多种客户端"]
        a2["K30 账号与浏览器管控<br/>只用公司账号"]
    end
    subgraph B["② 开发环境 · 代码在哪里写"]
        direction TB
        b1["K32 云端研发环境检查<br/>自动执行配置 · CI Agent"]
        b2["K31 运行环境体检<br/>从内部实测"]
    end
    subgraph C["③ 部署 · 服务在哪里跑"]
        direction TB
        c1["K26 部署与行为基线"]
        c2["K27 工作流编排审计"]
        c3["K29 AI 网关配置审计"]
    end
    A ==>|"合规的客户端和账号"| B
    B ==>|"评审过的仓库和镜像"| C
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#e3ebf9,stroke:#2f66c9
    style C fill:#f8edcc,stroke:#b38300
```

读图要点：

- K13 和 K30 生成策略，其余五个产品做检查。策略要由 MDM、网关和云平台下发。
- 检查类产品的退出码相同：0 通过，1 需要人看，2 停止。流水线可以直接使用。
- 静态检查看文件，K31 看实际环境。两者结果不同时，以 K31 为准。
- 局限：这些产品只认识写进规则的错误。没有发现不等于安全。

## 3. 产品介绍

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。"局限"说明这个 MVP 做不到什么；"引入的风险"和"实现难点"适用于这一类产品，也包括采购的产品。

### <a id="k13"></a>K13 研发 Agent 基线管理

**用一份公司策略生成编码 Agent 的托管配置，并检查漂移。**

每个开发者自己配置 Agent，就会有人打开全自动模式，也会有人允许读取密钥目录。员工只向 AI 提功能要求时，也没有人把安全编码规范告诉 AI。

MVP 能做到：

- 一份 YAML 写明：禁止读取的路径、拒绝和询问的命令、允许的域名、MCP 地址和插件市场。
- 生成 Claude Code 和 Codex 的托管配置文件。
- 只读比对本机配置，列出与基线不同的地方。
- 用一份安全编码规范生成各工具的指令文件：14 条规则，其中 11 条每次加载；4 种语言有示例。
- 把规范写进仓库，只改自己的标记段。检查电脑和仓库中的规范是否缺失、过期或被覆盖。
- Agent 写完文件后，用同一份规范检查刚写的代码，让 Agent 马上修改。Agent 结束前再查一次全部改动，包括用命令写入的文件。

```bash
uv run adss baseline compile examples/baseline.yaml --out <输出目录>
uv run adss baseline check examples/baseline.yaml
uv run adss code-standard compile --out <输出目录>   # 生成各工具的规范文件，由 MDM 下发
uv run adss code-standard sync <仓库>                # 写进仓库的 AGENTS.md 和规则目录
uv run adss code-standard check --host               # 检查本机；检查仓库时写仓库路径
uv run adss code-standard scan <代码目录>
```

`tools/deploy/install-standard.sh` 把规范和基线装到 macOS 和 Linux 电脑上，由设备管理工具运行。写文件后的检查是插件中的钩子，安装方法见 `tools/README.md`。做法和各工具的差别见 [05 章](../chapters/05-ai-assisted-development.md) 6.6 节。

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 统一下发并锁定 AI 研发工具配置：权限模式、命令拒绝列表、密钥路径拒绝、Hooks、外部仓库受限模式 |
| 怎样起作用 | 生成、检查。前提：由 MDM 下发配置，并防止用户修改 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [DEV-02](../chapters/05-ai-assisted-development.md)：生成锁定配置和安全编码规范，并比对本机；不下发，不测钩子失效时客户端是否拒绝<br>[DEV-06](../chapters/05-ai-assisted-development.md)：禁用跳过确认的参数；没有限定默认模式，没有关闭自动模式<br>[DEV-08](../chapters/05-ai-assisted-development.md)：按策略生成拒绝列表；不保证必需项，示例缺递归删除等四类<br>[DEV-09](../chapters/05-ai-assisted-development.md)：Claude 拒读密钥路径；Codex 没有，示例缺多个必需路径<br>[SCM-05](../chapters/11-ai-supply-chain.md)：生成 Claude 插件市场白名单；不管 Codex 和手工复制的 Skill<br>[CLD-26](../chapters/21-cloud-deployment-external-ai.md)：限制 Claude Code 和 Codex 全自动；不覆盖其他 Agent<br>[CLD-42](../chapters/21-cloud-deployment-external-ai.md)：Claude 限定登录组织和提供方；Codex 不限模型提供方 |
| 设计参考 | 厂商托管设置文档 |
| 验证 | 自动化测试；**没有在真实终端下发，写文件后的钩子没有在真实的 Claude Code 和 Codex 会话中运行** |
| 局限 | 只生成文件，由 MDM 下发。基线配置不支持 Gemini CLI 和 Cursor；规范支持 Cursor，不支持 Gemini CLI。安装脚本不支持 Windows，Windows 要由设备管理工具复制文件。规范的检查逐行匹配，跨行的写法和变量传递会漏掉；登录和数据归属没有程序检查；新依赖和测试弱化只在合并请求中检查 |
| 引入的风险 | **错误的基线会同时影响全部研发。** 下发通道失守后，攻击者可以改写每台电脑的 Agent 配置。基线太严时，研发会改用没有管控的工具。 |
| 实现难点 | **工具更新快，配置项经常变化。** 各工具的配置格式不同，部分限制只是提示，不是强制。新版本会增加默认开启的能力。管理员权限的员工可以改回去。 |
| 降低方法 | 先在小组试用，再逐步下发。每次升级后重新验证限制。检查实际状态，不只检查下发记录 |
| 生产选择 | 配置 + 自研分发。示例：各 AI 研发工具的企业托管配置；MDM 下发 |

### <a id="k30"></a>K30 AI 账号与浏览器管控

**让员工只能用公司账号访问 AI，并管住浏览器助手。**

允许访问一个 AI 网站，就同时允许了个人账号。数据会进入个人账号，企业无法删除。

MVP 能做到：

- 生成租户限制请求头、浏览器策略、客户端登录限制和 AWS Bedrock 策略。
- 从代理日志找出使用个人账号的用户。
- 检查浏览器扩展目录，列出白名单之外、权限过大的扩展。
- 检查一台电脑能不能绕过公司 AI 网关：环境变量、shell 启动文件和 Claude Code、Codex、Continue、aider 的配置中有没有模型提供商的密钥（只输出前 6 个字符），请求地址是不是网关，网关地址是写在托管配置中还是只写在员工能改的用户配置中。加 `--probe` 时尝试连接模型提供商的 API 域名。

```bash
uv run adss baseline compile examples/baseline.yaml --out <输出目录>
uv run adss baseline accounts <代理日志.csv> --company example.com
uv run adss baseline extensions <浏览器扩展目录>
uv run adss aiclient check --gateway https://ai-gw.example.com --probe   # 在员工电脑上只读运行
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 租户限制；客户端强制公司登录；浏览器助手和扩展白名单；云模型平台策略；个人账号统计 |
| 怎样起作用 | 生成、检查。前提：由 MDM、解密 TLS 的代理和 AWS 组织下发策略 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [USE-04](../chapters/04-employee-ai-assistants.md)：生成扩展白名单并检查已装扩展；不管 AI 会议机器人和 AI 浏览器<br>[USE-06](../chapters/04-employee-ai-assistants.md)：生成租户限制，找出个人账号；不强制 SSO，只覆盖四家厂商<br>[USE-08](../chapters/04-employee-ai-assistants.md)：从员工电脑实测能不能连到模型提供商；只测 TCP 连接，不配置阻断，没有阻断页<br>[CLD-41](../chapters/21-cloud-deployment-external-ai.md)：生成 Squid 租户标识规则；未登录阻断只覆盖 ChatGPT<br>[CLD-42](../chapters/21-cloud-deployment-external-ai.md)：限制 Claude Code 登录和提供方；检查电脑上的提供商密钥和请求地址，覆盖四种客户端；Codex 不限提供方，不检查 IDE 插件和浏览器<br>[CLD-44](../chapters/21-cloud-deployment-external-ai.md)：生成 AWS 的模型、端点和护栏策略；不开启日志，不支持其他云 |
| 设计参考 | 各厂商租户限制文档 |
| 验证 | 自动化测试；**策略文件没有在真实租户、浏览器和 AWS 账号验证** |
| 局限 | 看不到手机和个人电脑；加入请求头需要能解密 TLS 的网关；上线前逐个服务实测。终端检查只认识列出的变量名和密钥格式，看不到项目目录中的 `.env`、密钥管理器和自己写的脚本；网络探测只建立 TCP 连接，代理接受连接后再拒绝时会误报 |
| 引入的风险 | **TLS 解密影响隐私和安全。** 加入租户请求头需要解密流量，解密点会看到员工的全部内容。策略错误会让全公司不能使用 AI。 |
| 实现难点 | **个人设备和手机不受控。** 每个 AI 服务的限制方法不同，有的没有企业版限制。浏览器助手变化快，用户换一个浏览器就能绕过。证书固定的客户端不能解密。 |
| 降低方法 | 启用前告知员工（USE-17）。只解密 AI 域名，排除医疗和银行站点。先观察，再阻断。提供好用的公司账号（CLD-45） |
| 生产选择 | 配置 + 采购。示例：SWG / CASB 的请求头注入；MDM；企业浏览器策略 |

### <a id="k31"></a>K31 Agent 运行环境体检

**从 Agent 的位置实测：它能拿到什么凭证，能到达哪里。**

沙箱的配置常与预期不同。读配置文件不能证明隔离有效。

MVP 能做到：

- 在当前环境运行检查：凭证文件、环境变量、SSH Agent、集群令牌和容器引擎。
- 测试能否直接访问互联网和云元数据服务。
- 检查能否修改启动文件或 Agent 配置，从而影响以后的会话。
- 检查脚本只用标准库，可以在容器、CI 或云端会话中运行，再带回结果判定。它只报告名称和路径，不读取凭证的值。

```bash
uv run adss runtime --network                       # 体检当前环境
uv run adss runtime --sandbox                       # 体检 K14 沙箱
uv run adss runtime --script > probe.py             # 在别处运行，再用 --result 判定
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 从环境内部实测可读凭证、网络可达、主机接触面和隔离强度 |
| 怎样起作用 | 检查。前提：启动流程先运行体检，并按退出码停止使用 |
| 完全做到的控制 | [CLD-15](../chapters/21-cloud-deployment-external-ai.md) |
| 部分做到的控制 | [IAM-18](../chapters/13-identity-access-secrets.md)：报告环境变量中的凭证名；不查镜像、日志和追踪，不改变交付<br>[CLD-02](../chapters/21-cloud-deployment-external-ai.md)：报告会话中的环境变量和凭证文件；不查部署文件，不注入短期凭证<br>[CLD-10](../chapters/21-cloud-deployment-external-ai.md)：实测元数据和一个公网地址；不设置出站拒绝，默认不测网络<br>[CLD-11](../chapters/21-cloud-deployment-external-ai.md)：实测 root、套接字、高危能力和集群令牌；不判只读根和资源上限<br>[CLD-14](../chapters/21-cloud-deployment-external-ai.md)：报告能读到的日常凭证；不提供隔离环境，不判断虚拟机级隔离<br>[CLD-17](../chapters/21-cloud-deployment-external-ai.md)：列出 Linux 上监听全部网卡的端口；不测鉴权，不看本地端口 |
| 设计参考 | NVIDIA 和 Anthropic 的沙箱指南 |
| 验证 | 自动化测试；本机 |
| 局限 | 只测试列出的路径和地址；不尝试逃逸；不能代替渗透测试 |
| 引入的风险 | **体检报告列出凭证位置和可达地址。** 报告就是逃逸路线图。探测内网会触发告警。"体检通过"会被理解为不能逃逸。 |
| 实现难点 | **只能测到已经想到的路径。** 环境由镜像、平台和用户配置共同决定，每次启动可能不同。没有发现凭证，不代表凭证拿不到。 |
| 降低方法 | 报告不写凭证的值，并限制访问。每次更换镜像后重新运行。告知安全运营团队测试时间 |
| 生产选择 | 自研。示例：体检脚本；CIS 基准 |

### <a id="k32"></a>K32 云端研发环境检查

**检查仓库中会自动执行的配置，以及 CI 中的 AI Agent。**

打开一个仓库，就可能运行其中的命令。外部人员写的 Issue，也可能指挥有写权限的 CI Agent。

MVP 能做到：

- 检查开发容器、编辑器任务、终端环境变量和云端 Agent 的启动命令。
- 检查仓库中编码 Agent 的配置：Claude Code 和 Gemini CLI 的钩子、Cursor 常驻规则中的命令。
- 检查仓库的 `.env`：改变下载源、代理、证书和加载器的变量。
- 找出公开端口、主机凭证挂载和关闭工作区信任的设置。
- 检查 CI 工作流：外部触发、写权限、密钥、没有锁定的 Action 和直接拼接的外部文本。外部人员能触发的 Agent 带着模型密钥时，提醒改用这个任务专用、有费用上限的密钥（规则 I021）。
- 指出编码和部署共用凭证的任务。

```bash
uv run adss cloud-check samples/cloud/bad
uv run adss cloud-check <自己的仓库>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查开发容器、编辑器自动任务、CI 工作流权限和云端 Agent 配置 |
| 怎样起作用 | 检查。前提：由 CI 按退出码阻止合并；平台设置另外检查 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [DEV-04](../chapters/05-ai-assisted-development.md)：查开发容器、IDE 任务、Agent 钩子和 Cursor 常驻规则；不查 MCP 自启、Git 钩子和扩展推荐<br>[DEV-12](../chapters/05-ai-assisted-development.md)：找出同一 CI 任务中的编码和部署；不查云端 Agent 的生产权限<br>[PDL-17](../chapters/20-product-lifecycle.md)：查 GitHub 任务和工作流的写权限与密钥；不查任务拆分<br>[PDL-19](../chapters/20-product-lifecycle.md)：找出同一 CI 任务中的编码和部署；不查云端 Agent 的生产权限<br>[CLD-02](../chapters/21-cloud-deployment-external-ai.md)：查开发容器的环境变量和挂载；不查镜像和快照，不注入短期凭证<br>[CLD-04](../chapters/21-cloud-deployment-external-ai.md)：查是否声明权限和时间上限；不查人工批准和分支保护<br>[CLD-06](../chapters/21-cloud-deployment-external-ai.md)：找出自动执行配置、仓库 `.env` 中改变下载源和加载器的变量，以及关闭的工作区信任；不执行评审和受限模式<br>[CLD-07](../chapters/21-cloud-deployment-external-ai.md)：找出仓库中设为公开的端口；不查也不设置平台默认值<br>[CLD-26](../chapters/21-cloud-deployment-external-ai.md)：查 CI、VS Code 和仓库内 Claude Code、Gemini CLI 配置的全自动选项；不查用户级配置、其他客户端和命令行默认值 |
| 设计参考 | Codespaces 自动执行研究 |
| 验证 | 自动化测试 |
| 局限 | 静态检查；看不到云平台和代码平台的在线设置。常驻规则只按命令写法识别，用自然语言描述的命令会漏报。仓库的 `.env` 只按变量名识别下载源、代理、证书和加载器（规则 I020），不认识各工具自己的变量，也不检查 `.env.local` 等其他文件名 |
| 引入的风险 | **结果给出可投毒的仓库和流水线。** 发现清单告诉攻击者哪个流水线最容易利用。误报会拖慢合并。 |
| 实现难点 | **线上设置不在代码中。** 自动执行的文件种类不断增加，规则总是落后。分支保护、密钥范围和环境审批在平台上设置，文件中看不到。 |
| 降低方法 | 限制报告的访问。用平台接口补查在线设置。把自动执行的文件交给指定的人评审 |
| 生产选择 | 自研规则 + 开源。示例：zizmor、actionlint；平台组织策略 |

### <a id="k26"></a>K26 AI 部署与行为基线检查

**检查 AI 应用的部署边界，并比对它的实际行为。**

推理服务、向量库和 Agent 常以默认配置上线：没有鉴权，对公网开放，以 root 运行。

MVP 能做到：

- 一条命令检查整个仓库（`posture`）：找出 Dockerfile、Compose、Kubernetes 清单、Helm 和 AI 网关配置，合成一份结果。不联网，不修改被检查的目录，不显示密钥，列出没有检查的文件。
- 输出文本、JSON、SARIF、GitLab 和 HTML 报告。已有的发现可以登记负责人、理由和到期日，流水线只拦新增的问题。流水线模板在 `tools/ci/`。
- 找出特权容器、主机目录、明文密钥、没有锁定的镜像和执行远程代码的模型加载。
- 找出关闭了鉴权或使用默认口令的 AI 服务，以及没有只读根文件系统或没有丢弃能力的容器。
- 找出对外开放的 AI 服务，以及没有出站限制的工作负载。
- 查 AI 组件的已知漏洞（`ai-vuln`）：61 个常用的 AI 组件，2,766 条公开记录，数据来自 OSV，截至 2026 年 12 月 26 日。从 Compose、Dockerfile、Kubernetes、Helm、依赖文件和锁文件中读取版本，不联网。
- 版本浮动、读不出版本、没有数据或数据超过 30 天时，结论是"无法判断"，不是"没有漏洞"。两个数据库的范围不一致时，请人确认。
- 找出已知被投毒的版本。
- 把声明的域名、工具、模型和调用频率与审计日志比对，列出超出声明的行为。

```bash
uv run adss posture <仓库>                           # 默认只报告
uv run adss posture <仓库> --out <报告目录> --baseline <基线文件> --fail-on high
uv run adss deploy-check samples/deploy/bad         # 应该得到发现
uv run adss ai-vuln check <项目目录>
uv run adss ai-vuln update                          # 从 OSV 更新数据，需要联网
uv run adss behaviour <行为基线.yaml> --agent <Agent>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查容器、编排文件和推理服务暴露；把声明的工具、模型和出站与日志比对 |
| 怎样起作用 | 检查。前提：由 CI 按退出码阻止部署，由集群执行网络策略 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [SCM-06](../chapters/11-ai-supply-chain.md)：发现浮动的镜像标签和下载即执行；不要求也不校验内容哈希<br>[IAM-18](../chapters/13-identity-access-secrets.md)：发现镜像、构建参数和部署文件中的密钥；不检查日志、追踪和子进程<br>[CLD-02](../chapters/21-cloud-deployment-external-ai.md)：发现镜像和部署文件中的密钥；不检查会话和快照，不注入短期凭证<br>[CLD-09](../chapters/21-cloud-deployment-external-ai.md)：检查已知 AI 服务是否对外开放、是否关闭鉴权或使用默认口令；只看文件，不看线上状态<br>[CLD-10](../chapters/21-cloud-deployment-external-ai.md)：检查出站策略；自有镜像的 Compose 会漏报<br>[CLD-11](../chapters/21-cloud-deployment-external-ai.md)：检查 root、特权、挂载、集群令牌、只读根文件系统和丢弃能力；不看运行中的容器，Compose 的资源上限没有检查<br>[CLD-12](../chapters/21-cloud-deployment-external-ai.md)：比对工具、模型和出站域名；只有每小时上限，没有每日调用上限<br>[CLD-13](../chapters/21-cloud-deployment-external-ai.md)：发现没有锁定版本的镜像，查 61 个 AI 组件的已知漏洞；不查其他组件，不跟踪补丁时限<br>[CLD-35](../chapters/21-cloud-deployment-external-ai.md)：发现有已知漏洞的网关版本；弱口令和鉴权由 K29 检查 |
| 设计参考 | Pod 安全标准；agent-sandbox |
| 验证 | 自动化测试；46 个公开 AI 项目的部署文件，874 条发现：对照原文件阅读 409 条，误报 12 条；465 条"缺少某项设置"的发现只用另一段程序核对，见 [P08](P08-verification.md) 第 2.12 节。流水线模板**没有**在真实的 GitHub 和 GitLab 中运行。漏洞检查另用一段独立的程序核对 15 个 PyPI 组件版本，没有遗漏 |
| 局限 | `posture`：Helm 模板要先渲染，打包的子 Chart 不解开；每个文件最多 2 MB；基线中已接受的密钥换成同一位置、同样长度的另一个时不会再报告；开发者能修改仓库中的基线，要用 CODEOWNERS 评审；漏报没有测量。Qdrant 和 Weaviate 的鉴权规则依据官方文档的摘要〔二手〕。漏洞检查只覆盖清单中的组件，按镜像名称识别，改名的镜像看不到；带构建后缀的版本按基础版本比较，厂商自己修补过的版本会误报；部分范围由 CVE 转换而来，CVSS 4 的分数是上限；OSV 中没有 Dify Sandbox、Dify Plugin Daemon、Ollama 的 Python SDK 和 Triton 的数据。静态检查，线上配置可能与文件不同；行为比对只看得到 ADSS 日志中的事件 |
| 引入的风险 | **基线把坏行为学成正常。** 建立基线时已经存在的异常会被当作正常。基线太窄时，每次更新提示都会告警。 |
| 实现难点 | **AI 的行为本来就不固定。** Agent 的工具顺序和访问地址随任务变化，没有稳定模式。部署文件与线上配置会不一致。 |
| 降低方法 | 基线只管工具、域名和身份，不管顺序。先评审，再固化。模型或提示变更后重新建立 |
| 生产选择 | 开源 + 自研规则。示例：Trivy、Checkov、Kyverno；Falco |

### <a id="k27"></a>K27 工作流编排审计

**检查 Dify 和 n8n 工作流中从外部输入到危险节点的路径。**

业务人员拖动几个节点，就能让外部邮件触发代码或 HTTP 请求。没有人评审画布。

MVP 能做到：

- 把画布当作数据流图。从不可信输入出发，查找到代码、HTTP 和工具节点的路径。
- 检查路径中间有没有人工节点。
- 找出明文密钥、由变量决定的请求地址、内网地址和没有鉴权的 Webhook。
- 提示导出文件中残留的测试数据。

```bash
uv run adss workflow-check samples/workflow/dify-bad.yml
uv run adss workflow-check samples/workflow/n8n-bad.json
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 解析编排平台的导出文件；找出从不可信输入到代码、HTTP 和工具节点的路径；检查明文密钥 |
| 怎样起作用 | 检查。前提：CI 按退出码阻止发布，平台关闭直接编辑 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [CLD-31](../chapters/21-cloud-deployment-external-ai.md)：审计导出文件；不导出，不阻止未审计的发布<br>[CLD-32](../chapters/21-cloud-deployment-external-ai.md)：查到达写操作和代码节点的路径；放过 GET 请求<br>[CLD-33](../chapters/21-cloud-deployment-external-ai.md)：查常见密钥格式、密钥变量和请求头；其他位置的随机串会漏掉<br>[CLD-34](../chapters/21-cloud-deployment-external-ai.md)：查 SSRF 地址和无鉴权 Webhook；不查部署位置、默认密钥和沙箱 |
| 设计参考 | 污点分析 |
| 验证 | 自动化测试 |
| 局限 | 只支持 Dify 和 n8n；静态检查；n8n 的部分结构没有用官方资料核实 |
| 引入的风险 | **只查到已支持平台的已知节点。** 导出的流程文件可能有密钥，审计工具会接触它们。业务人员把"审计通过"理解为可以连接任何数据。 |
| 实现难点 | **低代码流程没有固定语义。** 代码节点可以做任何事，静态分析只能标出来。平台更新后结构会变。业务人员数量多，流程没有版本和负责人。 |
| 降低方法 | 导出前去掉密钥。有代码节点的流程按代码评审。发布权限与编辑权限分离 |
| 生产选择 | 自研。示例：Dify、n8n 导出文件 + 自研规则 |

### <a id="k29"></a>K29 AI 网关配置审计

**检查自建 AI 网关的配置、版本和在线行为。**

网关集中保存全部上游密钥和提示。它被攻破时，所有应用同时失守。

MVP 能做到：

- 检查 LiteLLM、One API、New API、Higress、Portkey 和 agentgateway 的配置。`posture` 会在仓库中自动找到它们。
- 检查 LiteLLM 和 Higress 的护栏是否真的拦截：只记录、出错放行、没有默认启用、只检查请求，都会报告。
- 识别有公开漏洞或被植入恶意代码的版本，四种网关都查。
- 找出没有鉴权的 Portkey 日志控制台。真实的 Portkey 1.15.2 默认启动时，不带凭证就能读到其他人的提示词。
- 找出写在文件中的主密钥、未批准的上游、正文日志、透传和外部回调。
- 对自己管理的网关在线测试：没有凭证能否访问，调用方能否指定上游。最多发送 5 个小请求，不尝试口令。
- 检查中转服务有没有改动内容（`--content`）：发送已知答案的请求，比较命令是否被改写、内容是否被截断、有没有加入隐藏的提示、流式回答是否完整、模型名称是否一致。

```bash
uv run adss gateway-check samples/gateway/litellm-bad.yaml
uv run adss gateway-check --probe <自己的网关地址> --token-env <保存令牌的变量名>
uv run adss gateway-check --probe <中转地址> --content --token-env <保存令牌的变量名> --model <模型>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查网关版本、主密钥、上游、日志、透传和管理接口；探测运行中的网关 |
| 怎样起作用 | 检查。前提：由网关管理员按结果修改配置 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [MDL-12](../chapters/09-model-security.md)：找出通配模型和名称中没有日期或版本编号的模型；只报告，不阻断<br>[CLD-35](../chapters/21-cloud-deployment-external-ai.md)：查四种网关的版本、LiteLLM 的弱口令，以及 LiteLLM、Higress 和 agentgateway 的鉴权；不查公网暴露、SSO 和镜像哈希<br>[CLD-36](../chapters/21-cloud-deployment-external-ai.md)：找出写在文件中的密钥；不查虚拟密钥的预算、有效期和模型范围<br>[CLD-37](../chapters/21-cloud-deployment-external-ai.md)：查正文日志、保留期、外部回调、LiteLLM 的调试模式和 Portkey 的日志控制台；不抽查数据库中的记录<br>[CLD-38](../chapters/21-cloud-deployment-external-ai.md)：按白名单检查 LiteLLM 和 Higress 的上游，检测中转有没有改写内容；不查 One API 和 New API 的渠道<br>[CLD-39](../chapters/21-cloud-deployment-external-ai.md)：查透传、自带上游（包括 Portkey 的自定义上游）和接口文档；不查插件和管理接口 |
| 设计参考 | 项目加固文档和安全公告 |
| 验证 | 自动化测试；本机网关，包括真实的 Portkey 1.15.2。agentgateway 和 New API 的新规则依据官方文档的摘要，没有打开原文〔二手〕。中转检查只用自己写的假中转测过，**没有**测过真实的中转服务和正在运行的 Higress |
| 局限 | 只认识六种网关，其中 Portkey 和 agentgateway 不查版本漏洞；中转可以只对部分用户或部分请求改动内容，一次检查通过不能证明它可信；模型名称一致也不能证明用的是这个模型；其他网关只能在线测试 |
| 引入的风险 | **审计需要管理权限，自己也接触密钥。** 审计工具读取网关配置，可能看到密钥。在线测试会产生真实调用和费用。 |
| 实现难点 | **版本和漏洞变化太快。** 网关项目更新频繁，漏洞公告与版本号对不上。同一个选项在开源版和企业版中含义不同。插件让每个部署都不一样。 |
| 降低方法 | 只读权限运行，输出不写密钥的值。订阅项目的安全公告。公告发布后 72 小时内（建议值）确认是否受影响 |
| 生产选择 | 自研规则。示例：项目加固文档 + 自研检查 |
