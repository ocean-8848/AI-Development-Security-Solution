# 阿里、蚂蚁：AI 基础设施与 AI 安全能力

> 调研快照，截至 2026-12-26，不再更新。

核对日期：2026-12-26。

**标记**：没有标记 = 我打开了原文或源代码；〔二手〕= 只看到搜索摘要或转述；〔自报〕= 厂商自己的数字；〔推断〕= 我的判断。
**限制**：本环境打不开 `help.aliyun.com`、`developer.aliyun.com`、`qbitai.com`。所以阿里云商业产品的内容几乎全是〔二手〕。开源项目读的是源代码。没有运行其中任何一个项目。

**读过的源代码**（浅克隆，路径都相对于仓库根目录）

| 简称 | 仓库 | 提交（日期） |
|---|---|---|
| HG | https://github.com/alibaba/higress | 6bfed3c（2026-12），VERSION 为 v2.2.8 |
| NC | https://github.com/alibaba/nacos | 6ba5e32（2026-12） |
| OS | https://github.com/alibaba/OpenSandbox | 10678b0（2026-12） |
| AS | https://github.com/agentscope-ai/agentscope | bb5f62f（2026-12），2.0.14dev |
| AT | https://github.com/agentscope-ai/HiClaw （README 中已改名 AgentTeams） | f18ac47（2026-12） |
| AN | https://github.com/alibaba/anolisa | a20e016（2026-12） |
| AA | https://github.com/antgroup/ClawAegis （README 中名为 AgentAegis） | 23d59b8（2026-06） |
| SG | https://github.com/inclusionAI/SingGuard-NSFA | d5a27c4（2026-07） |

## 1. 基础设施

| 类别 | 名称 | 一句话 | 来源 |
|---|---|---|---|
| 模型平台 | 百炼 | 模型和 Agent 应用平台。可在控制台的安全管理页授权 AI 安全护栏；请求头 `X-DashScope-DataInspection` 可打开审核 | 〔二手〕https://help.aliyun.com/zh/document_detail/2923687.html 、https://developer.aliyun.com/article/1682416 |
| 模型平台 | PAI | 训练和部署平台。智能体安全中心每天同步它的资产 | 〔二手〕https://help.aliyun.com/zh/asc/access-agent-security-center-1 |
| AI 网关 | Higress（开源） | 基于 Envoy 和 Istio。AI 能力写成 Wasm 插件。能代理模型，也能托管 MCP Server | HG `README_ZH.md` |
| AI 网关 | 阿里云 AI 网关（商业版） | 消费者认证（含 MCP 工具级）、Token 限流、按 Token 或 Credits 的消费者配额；2026-01 MCP Server 支持 JWT；2026-03 限流增加 7 天和 30 天周期 | 〔二手〕https://help.aliyun.com/zh/api-gateway/ai-gateway/product-overview/new-feature-release-notes-ai-gateway 、https://developer.aliyun.com/article/1750829 |
| Agent 平台 | AgentScope 2.0（开源） | Agent 框架。自带权限引擎和沙箱工作区（Docker、Bubblewrap、E2B、OpenSandbox、K8s 等）。旧的 agentscope-runtime 已公告归档 | AS `README_zh.md`；https://github.com/agentscope-ai/agentscope-runtime |
| Agent 平台 | AgentTeams，原名 HiClaw（开源） | 多 Agent 协作。Worker 只有一个消费者令牌，真实的 API Key 和 GitHub PAT 留在 Higress 网关 | AT `README.zh-CN.md` |
| Agent 平台 | AgentRun（商业） | 函数计算上的 Agent 托管平台，可接 Agent Identity | 〔二手〕https://help.aliyun.com/en/agentidentity/using-agent-identity-in-agenrun |
| 注册中心 | Nacos AI Registry（开源） | 登记 MCP Server、Skill、Prompt、AgentSpec、Agent。发布前可走一条检查流水线。可从 MCP 官方注册中心导入，来源只能由运维配置 | NC `plugin/ai/.../PublishPipelineResourceType.java`、`doc/ai-resource-import-operator-guide.md` |
| 沙箱 | OpenSandbox（开源） | 沙箱平台，已进入 Agentic AI Foundation。Docker 或 Kubernetes；可选 gVisor、Kata、Firecracker；自带出站控制和凭证注入 | OS `README.md` |
| 操作系统 | ANOLISA（开源；商业版为 Alibaba Cloud Linux 4 Agentic Edition〔二手〕） | 给 Agent 用的 Linux 组件：安全核心、观测、Skill 文件系统、工作区快照、记忆 | AN `README_zh.md`；https://help.aliyun.com/zh/alinux/agentic-os |
| 身份 | 阿里云 Agent Identity（商业） | 给 Agent 工作负载身份，托管 API 密钥和 OAuth 令牌，用 OIDC 接企业登录 | 〔二手〕https://help.aliyun.com/zh/agentidentity/what-is-agent-identity |
| 身份 | 蚂蚁 APASS、IIFAA 智能体可信身份工作组 | 2026-09 发布。面向智能体商业活动：身份注册、持续核验、存证。称接入超过 100 万个 Agent〔自报〕 | 〔二手〕https://cn.chinadaily.com.cn/a/202609/11/WS6aa3a0bce4b09a165c78966c.html |
| 机密计算 | ECS gn8v-tee | TDX 加机密 GPU。远程证明通过后，密钥服务才放出密钥 | 〔二手〕https://help.aliyun.com/zh/ecs/user-guide/build-a-heterogeneous-confidential-computing-environment |
| 观测 | LoongSuite（开源） | OpenTelemetry 发行版，给 Agent 框架和模型 SDK 自动埋点。LoongSuite Pilot 采集本机的 Claude Code、Codex、Cursor | https://github.com/alibaba/loongsuite-python-agent `README-zh.md`（2026-12） |
| 观测 | AgentSight（开源，ANOLISA 的一部分） | 用 eBPF 挂在 SSL 库上读明文，不改 Agent。记录模型调用、命令和进程树。需要 root；`--no-ebpf` 只读会话文件 | AN `src/agentsight/README_zh.md` |

## 2. 安全产品与能力

### 2.1 Higress 的安全插件（开源）

路径省略了 `plugins/`。执行点都在网关。

| 插件 | 具体做什么 | 读代码后发现的陷阱 |
|---|---|---|
| `wasm-go/extensions/ai-security-guard` | 把提示和回答发给阿里云内容安全。识别内容合规、提示词攻击、敏感数据、恶意 URL、幻觉。可以按消费者设不同阈值，也可以脱敏 | ① `checkRequest` 和 `checkResponse` 默认都是关。② 提示词攻击等阈值默认是 `max`，敏感数据默认是 `S4`：文档写明这两档"检测但不拦截"。③ 默认只取最后一条消息（`messages.@reverse.0.content`）。④ 安全服务出错时放行（`config/config.go` 的 `SetDefaultValues`；`text/openai.go` 的 `callback`） |
| `wasm-go/extensions/qwen3guard` | 调用自己部署的 Qwen3Guard 判断安全。只要求对方是 OpenAI 兼容接口，并且回答中有 `Safety: Safe/Unsafe/Controversial` 一行 | 出错、超时、超过大小都放行；默认只拦 `Unsafe`；默认也只取最后一条消息（README"失败策略"） |
| `wasm-rust/extensions/ai-data-masking` | 敏感词拦截、正则替换，可以还原。新版可检查工具参数和工具定义，按"工具加字段路径"白名单还原 | 工具参数和工具定义的检查默认都关 |
| `wasm-go/extensions/ai-token-ratelimit`、`ai-quota` | 按消费者、请求头、IP 等限制 Token；固定额度 | 多条规则从"命中第一条"改成"全部评估"，没有改版本号 |
| `wasm-go/extensions/mcp-server` | REST 转 MCP；`allowTools` 限制工具；前置插件可用请求头 `x-envoy-allow-mcp-tools` 再收窄 | 不写 `allowTools` 等于全部允许。`security` 只提取凭证，不验证客户端身份。`allowUnsafePathArgs` 恢复不安全的拼接。`passthroughAuthHeader` 把客户端的 Authorization 原样转给后端 |
| `wasm-go/extensions/ai-statistics` | Token、时延、日志 | `use_default_attributes: true` 会记录消息、问题和回答的正文 |
| `wasm-cpp/extensions/key_auth` 等认证插件 | 消费者认证 | `global_auth: false` 时，没有单独配置的路由不认证 |

Higress 的公开漏洞：
- 2.0.0 到 2.2.8 之前：basic-auth、hmac-auth、oauth 插件没有先删除客户端自带的 `X-Mse-Consumer`，已认证的调用方可以冒充别的消费者（CVE-2026-151060）〔二手〕https://cve.threatint.com/CVE/CVE-2026-151060 。当前源码中 oauth 和 basic-auth 已经先删除这个请求头（`wasm-cpp/extensions/oauth/plugin.cc:256`）。
- 2.2.4 之前：畸形 Cookie 使插件崩溃，跳过 Token 限流（CVE-2026-92790）〔二手〕https://osv.dev/vulnerability/CVE-2026-92790 。
- 另有 2.0.4 和 2.2.6 修复的两条，见 Higress 的[安全公告](https://github.com/higress-group/higress/security/advisories)。

### 2.2 其他开源安全能力

| 名称 | 机制 | 执行点 |
|---|---|---|
| OpenSandbox 出站控制 | DNS 代理加 nftables，默认拒绝。平台的拒绝清单优先于用户的允许。启动失败就停止 | 沙箱的网络命名空间（OS `docs/architecture/network/egress.md`） |
| OpenSandbox Credential Vault | 沙箱里只有假密钥。出站代理按"主机、方法、路径"匹配，把真密钥写进请求头或替换占位符。值只写不读；响应头中的密钥会被抹掉；路径穿越返回 403。前提是默认拒绝的网络策略，不支持 gVisor | 出站代理，解密 TLS（OS `docs/guides/credential-vault.md`） |
| OpenSandbox 扫描检测 | 统计被拦的包。10 秒内反复碰云元数据地址，或扫很多端口和主机，就告警或永久断网。默认关闭 | 出站边车（OS `docs/guides/scan-detection.md`） |
| Nacos 发布流水线 | Skill、AgentSpec、Prompt 发布前调用外部扫描命令（Cisco skill-scanner 或 SkillSpector）。扫描器没装、出错、退出码不是 0，都拒绝发布。内置两种实现不包括 MCP。总开关在配置样例中是注释状态 | 注册中心的发布接口（NC `AbstractCommandPipelineService.java:94`、`SkillScannerPipelineService.java`） |
| ANOLISA AgentSecCore | 注入扫描、代码扫描、个人信息检查、签名的 Skill 账本、bubblewrap 加 seccomp 沙箱、Cedar 策略。接六种 Agent 的 Hook。它自评 OWASP Agentic Top 10 为 7 项 Full、3 项 Partial〔自报〕，并写明没有做运行时验证 | Agent Hook 和 Linux 守护进程（AN `src/agent-sec-core/README_zh.md`、`docs/user-guide/zh/agent-sec-core/owasp-agentic-top10.md`） |
| AgentScope 权限引擎 | 自动模式下由另一个模型审批。审批模型看到的是用户原话，不是压缩后的摘要；工具输出和记忆不能扩大授权。审批失败时问人 | Agent 进程内（AS `src/agentscope/permission/reviewer.py`、`_evidence.py`） |
| 蚂蚁 AgentAegis | OpenClaw 插件。扫描 Skill、拦高危命令、查工具结果、脱敏；拒绝向 `MEMORY.md`、`SOUL.md` 和 `memory/` 写入可疑或过大的内容。每项可设为拦截、观察、关闭 | Agent 进程内（AA `README_zh.md`） |
| 蚂蚁 SingGuard-NSFA | Agent 场景的护栏模型，0.8B 到 9B。查注入、窃取信息、恶意代码、危险操作、资源滥用。称 F1 超过 94%〔自报〕。README 中没有找到误拦率 | 由调用方执行（SG `README.md`；论文 arXiv 2607.13081 没有打开） |

### 2.3 商业产品（都是〔二手〕）

| 名称 | 具体做什么 | 来源 |
|---|---|---|
| AI 安全护栏 | 检测输入输出：内容合规、敏感数据、提示词攻击、恶意文件、恶意 URL、幻觉。单次最多 2000 字符，长文要切分 | https://help.aliyun.com/document_detail/2573826.html 、https://developer.aliyun.com/article/1686075 |
| 云安全中心 AI-BOM、AI-SPM | 盘点 30 多种 AI 组件；200 多条漏洞规则、40 多项配置检查、6 类密钥调用规则〔自报〕 | https://help.aliyun.com/zh/security-center/ai-spm 、https://developer.aliyun.com/article/1689734 |
| 智能体安全中心（ASC） | 汇总资产、护栏、运行时、数据、身份、Skill 检测、AI 红队。可接百炼、PAI、AgentRun、Dify、火山 AgentKit、OpenClaw。红队只出报告 | https://help.aliyun.com/zh/asc/what-is-the-agent-security-center |
| Agent Identity 访问策略 | 策略用 Cedar 写。AI 网关拦下每次 MCP 工具调用去求值。令牌同时带 Agent 和用户身份。先观察、再拦截。只支持经 AI 网关发布的自建 MCP | https://help.aliyun.com/en/agentidentity/agent-permissions-overview 、https://help.aliyun.com/en/agentidentity/policy-description |
| AgentCore 双身份检查 | 调用链同时有用户和 Agent 时，两者都有权才放行 | https://www.alibabacloud.com/help/agentcore/identity-transfer-and-access-control-of-enterprise-agent |
| 蚁天鉴（蚂蚁数科） | 大模型评测和防护。2025-07 报道增加 Agent 对齐、MCP 扫描、智能体扫描、零信任防御 | https://fund.eastmoney.com/a/202507283469219597.html |
| 蚁天鉴 2.0"龙虾卫士" | 2026-03 发布，面向 OpenClaw。没有读到机制 | https://www.qbitai.com/2026/03/389305.html |
| 蚁天鉴 MCP 接口 | PyPI 包 `antdigital-aico-guard-mcp-server` 0.1.3。只是客户端，要向蚂蚁数科申请账号。这一条我打开了 PyPI | https://pypi.org/project/antdigital-aico-guard-mcp-server/ |

## 3. 差距表

| 能力 | 谁有 | 我们的组件 | 做到多少（引用我们自己的文字） | 值得做 MVP 吗 | 能离线测试的最小版本 |
|---|---|---|---|---|---|
| **通用 HTTP 凭证注入**：沙箱中没有真密钥 | OpenSandbox、AgentTeams | K11、K15、K14 部分有 | K06 只管模型密钥，K07 只管 MCP 的凭证。K15："不解密 TLS，看不到内容"。K11："租约只记录时间，值交出后到期也不会失效"。Agent 直接用 `git`、`curl` 调 API 时，仍要拿到真密钥 | **是**。直接解决"注入后带走密钥"。和 K07 不重复 | 不解密 TLS。做本机反向代理：Agent 访问 `http://127.0.0.1:端口/<绑定名>/…`，代理按主机、方法、路径匹配，从 K11 取值注入，再用 HTTPS 转发。测试用假上游 |
| **Higress 配置审计** | 没有找到专门工具 | K29 | "只认识三种网关；其他网关只能在线测试" | **是**。陷阱都在 YAML 中，规则容易写 | 读 `WasmPlugin` YAML 和镜像版本。规则见第 4 节 |
| **把我们的检查接进 Higress 和 Nacos** | 两者都留了外部接口 | K08、K03。目前只有 LiteLLM 插件 `examples/litellm_adss.py` | K08 是自己的 `/v1/check` 接口；K03 有命令行，但输出格式不同 | **是**。属于"在大家都用的开源产品上补充"，不用写 Wasm 或 Java | K08 加一个 OpenAI 兼容端点，回答写 `Safety: Unsafe`。K03 加一个参数兼容的包装命令 |
| **Agent 与用户都有权才放行** | 阿里云 Agent Identity、AgentCore〔二手〕 | K07 `mcphub`、K12 | K12："令牌的范围只取自 Agent 的授权，没有与用户自己的权限求交集"。`mcphub` 只按用户角色放行；`client` 名称只写日志（`mcphub.py:179`） | **是**，但排在后面：要先让每个 Agent 有可信的身份 | 工具目录加 `agents:` 清单；Agent 身份取自 K12 令牌，不取自请求头 |
| **记忆写入防护** | AgentAegis、ANOLISA | K09 只管 RAG 会话；K03 Hook 没有 | Hook 只检查 `CLAUDE.md`、`AGENTS.md`、`.claude/rules` 等（`hook.py:16`），不检查 `MEMORY.md`、`SOUL.md`、`memory/` | **是**，工作量小 | 扩展 `_RULES` 和 `scan.py` 的 `RULE_FILES`；写入含指令时询问或拒绝。用 Shell 写入仍可能绕过 |
| 沙箱内扫描检测和自动断网 | OpenSandbox | K16、K17 部分有 | UC-08 按"10 分钟 10 次拒绝"告警，不区分是否碰了元数据地址；K16 是"批处理，不是实时" | 可选，一条规则 | 新规则：同一 Agent 被拒绝访问元数据地址 1 次就告警 |
| eBPF 观测 | AgentSight | 没有 | K16 只看自己的日志。K14"不记录其他读文件、子进程和环境变量" | **否**。要 root 和内核，离线测不了。改为导入它的事件 | 用一份样本 JSON 测试导入。先核对它的导出格式，这次没有核对 |
| 注入分类模型 | SingGuard-NSFA、Qwen3Guard | K08 有接口，没有模型 | "仍漏过 15 / 32"；"没有攻击用语的注入仍找不到" | **否，不自己训练**。可以接入后用 K05 测 | 用假模型端点测适配；真实效果要下载模型 |
| AI-BOM、AI-SPM | 云安全中心 | K01、K02、K04、K26 | 单机，读文件和配置；不同步云账号 | **否**。名称不同，做法相近。缺的是云 API 接入，离线测不了 | — |
| Skill 扫描、签名账本 | ASC、ANOLISA、Nacos | K03、K04 | 已有扫描、签名、哈希比对、撤销隔离 | **否**，不是差距 | — |
| Token 限流、配额 | Higress、AI 网关 | K06 | 已有应用和用户两级 | **否**，不是差距 | — |
| 可还原脱敏 | ai-data-masking | K06 | 已有。但 K06 对工具参数自动还原；Higress 要求按工具和字段白名单还原 | 小改进，可做 | 不在白名单中的工具，参数保留占位符 |
| Cedar 策略语言 | Agent Identity、ANOLISA | K07 | 用 YAML 矩阵 | **否**。换语言不增加保护 | — |
| 审批模型只认用户原话 | AgentScope | K07 | K07 由本人在终端批准，不用模型代批 | **否**。只作设计参考 | — |
| 机密推理、远程证明 | 阿里云 ECS | 没有 | — | **否**。要硬件 | — |
| 智能体商业身份 | 蚂蚁 APASS | K12、K22 部分相关 | — | **否**。要行业联盟，读到的只有新闻 | — |

## 4. 最有价值的差距（按顺序）

### 第 1：凭证注入代理（扩展 K11 和 K15）
- **为什么**：现在 Agent 直接用命令行调业务 API 时，真密钥要进入它的环境。一次注入就能带走。
- **最小版本**：上表的本机反向代理。绑定写明主机、方法、路径、注入哪个请求头。
- **应该失败的测试**：① 沙箱环境变量和文件中找不到真值；② 假上游收到真值；③ 换主机、方法或路径，不注入并拒绝；④ `..` 和 `%2f` 不能越过路径边界；⑤ 上游跳转到别的主机时，不带密钥；⑥ 上游把密钥写回响应时被抹掉；⑦ 停用密钥后，下一次请求立即失败。
- **要写明的局限**：Agent 仍能通过代理使用密钥，只是拿不走；绑定越宽，风险越大；工具要能改接口地址；允许匿名写入的上游仍可外传其他数据。

### 第 2：K29 支持 Higress
规则都来自第 2.1 节：
1. 版本低于 2.2.8（低于 2.2.4、2.2.6 时分别列出对应漏洞）。
2. 有 `ai-proxy` 的路由没有认证插件，或 `global_auth: false`。
3. `ai-security-guard` 没有打开请求或响应检查；阈值仍是 `max` 或 `S4`。
4. 护栏只检查最后一条消息；提示"出错时放行"要配监控。
5. `mcp-server` 没有 `allowTools`；`allowUnsafePathArgs: true`；`passthroughAuthHeader: true`。
6. `apiTokens`、`accessKey`、`secretKey` 明文；插件镜像只有标签，没有哈希。
7. `ai-statistics` 记录正文。

测试：一套 bad、一套 good 样本。写规则前，再核对两条 CVE 的原始公告。阈值规则只适用于 `MultiModalGuard`；旧接口另有 `riskLevelBar`，默认 `high`。

### 第 3：接进 Higress 和 Nacos
- **K08 → Higress**：加 `/v1/chat/completions`，按 Qwen3Guard 的格式回答。Higress 的正则是 `(?mi)^Safety:\s*(Safe|Unsafe|Controversial)\b`（`qwen3guard/guard.go:15`）。测试直接用这条正则检查输出。局限：插件出错时放行，默认只送最后一条消息，所以只是信号，不是边界。
- **K03 → Nacos**：Nacos 允许改扫描命令的路径。它调用 `<命令> scan <目录> --fail-on-severity high --lenient --format markdown --detailed`，退出码 0 通过，其他拒绝。包装命令接受这些参数并调用 `component-trust scan` 即可。`adss` 的"转人工"是退出码 1，会变成拒绝，要写明。
- 两项都没有和真实的 Higress、Nacos 联调。合并前要做一次。

### 第 4：Agent 与用户双重授权（扩展 K07 `mcphub`）
- **测试**：用户有权、Agent 无权时拒绝；反过来也拒绝；改 `x-adss-client` 请求头不能获得权限。

### 第 5：记忆文件写入检查（扩展 K03 Hook）
- 工作量最小，可以和其他项一起做。

**不算差距的名称**：AI-SPM、AI-BOM、Skill 账本、Token 配额、Agent 安全中心。它们多是我们已有能力的平台化。真正的差别是云账号接入、控制台和规模，MVP 不能证明这些。

## 5. 没有找到、没有验证

**没有找到**
- 百炼、PAI-EAS 自己的机密推理文档。找到的都是 ECS 层的方案。
- 蚁天鉴的开源代码。
- 名为 AgentSec 的蚂蚁项目。
- SingGuard-NSFA 的第三方对比测试。
- 专门检查 Higress 配置的公开工具。只在搜索中没有见到，没有系统查找。

**没有验证**
- 全部阿里云商业产品的机制、价格和现行状态：官方文档打不开。要确认，需要在环境的网络设置中允许 `help.aliyun.com`。
- 两条 Higress CVE 的评分和原始公告正文。
- 所有〔自报〕数字，包括 SingGuard 的 F1、APASS 的接入数、AI-SPM 的规则数。
- 各开源项目的实际效果：只读了代码和文档，没有运行。
- AgentSight 的导出格式，以及它能否接 K16。
- 蚂蚁的隐语、HyperEnclave 与 Agent 的关系：没有深入查。
