# 腾讯：AI 基础设施、AI 安全产品和能力，与本项目的差距

> 调研快照，截至 2026-12-26，不再更新。

收录日期：2026-12-26。

标记：没有标记 = 打开了原始页面或源代码；〔二手〕= 只看到搜索摘要，没有打开原页；〔自报〕= 厂商自己的数字；〔实测〕= 本次在本地运行得到。

**先读这一点**：`cloud.tencent.com`、`tencentcloud.com`、`matrix.tencent.com` 和 `tencent.github.io` 在本环境不能访问。所以商业产品（网关、WAF、iOA、ADP、云安全中心）的内容全部是〔二手〕。只有 GitHub 上的开源项目是一手资料。商业产品的功能写进正文或产品页之前，要再打开原页核对。

## 1. 基础设施

| 类别 | 名称 | 一句话 | 来源 |
|---|---|---|---|
| 模型 | 混元 Hy4 | 2026-08 发布 preview，Apache 2.0；同时发布安全评估卡片〔二手〕 | [新华网，2026-08](https://www.news.cn/tech/20260828/b12d8417291b4193ba9e5d435a1a40db/c.html)、[凤凰科技](https://tech.ifeng.com/c/8yChdfRbhnQ) |
| 模型平台 | TokenHub | 混元和第三方模型的统一入口；有按量、保障和专属部署；控制面 API 管理 Key 和用量〔二手〕 | [产品页](https://cloud.tencent.com/product/tokenhub) |
| 训练平台 | TI 平台 | 搜索只得到方案宣传文章。没有找到模型仓库、权限和镜像扫描的专门文档 | — |
| 模型网关 | 云原生智能网关（AI 网关） | 多模型路由；按消费者、API 和路由限制总 Token、请求数和并发；有 MCP 网关能力〔二手〕 | [概述](https://cloud.tencent.com/document/product/1364/127525)、[限流](https://cloud.tencent.com/document/product/1826/134819)、[简介](https://cloud.tencent.com/document/product/1826/133162) |
| Agent 平台 | 智能体开发平台 ADP 4.0 | 构建、评测、分发、权限、安全、观测六个模块；企业、空间、应用三级权限〔二手〕 | [产品页](https://cloud.tencent.com/product/adp)、[ADP 4.0](https://adp.tencentcloud.com/en/blog/adp-4-0-international-enterprise-ai-transformation) |
| Skill 市场 | ADP 企业 Skill 专区 | 导入时自动扫描；在沙箱中安装运行，大约 5 分钟；管理员看报告后审批〔二手〕 | [Skills 介绍](https://cloud.tencent.com/document/product/1759/129561)、[新建 Skills](https://cloud.tencent.com/document/product/1759/129562) |
| Skill 市场 | SkillHub | 2026-03-11 上线的公共技能社区，突出安全扫描标识〔二手〕 | [钛媒体](https://www.tmtpost.com/7914774.html) |
| 运行时 | Agent Runtime（产品代号 `ags`） | 代码沙箱、浏览器沙箱、网关、记忆、观测；身份凭证支持 OAuth2 和 API Key〔二手〕 | [概述](https://cloud.tencent.com/document/product/1814/129423)、[产品页](https://cloud.tencent.com/product/ags) |
| 沙箱 | CubeSandbox | 开源，Apache 2.0。RustVMM 加 KVM，每个沙箱有独立内核，兼容 E2B SDK。冷启动小于 60 ms，额外内存小于 5 MB〔自报〕。当前 v0.9 | [README](https://github.com/TencentCloud/CubeSandbox/blob/master/README_zh.md) |
| 出站网关 | CubeEgress（在 CubeSandbox 中） | 透明代理：按域名、方法和路径放行，注入凭证，记录审计。见第 2 节 | [安全代理文档](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/zh/guide/security-proxy.md) |
| 观测 | CubeObservability | OpenTelemetry 追踪，接 Prometheus、Loki 或 Elasticsearch、Tempo、Grafana | [可观测性文档](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/zh/guide/observability.md) |
| 终端 | iOA | 腾讯自研自用的一体化办公安全平台（官网自述）〔二手〕 | [官网](https://ioa.cloud.tencent.com/) |

## 2. 安全产品与能力

### 2.1 商业产品（全部〔二手〕）

| 产品 | 具体做什么 | 在哪里执行 | 来源 |
|---|---|---|---|
| AI Agent 安全网关（原名大模型安全网关，2026-03 改名） | 登记模型和 MCP 资产；从流量发现 MCP Server；把业务 API 封装成 MCP；Token 限流；提示注入和工具投毒检测；敏感数据脱敏；应用认证和凭据管理。凭据接口在 2026-03-24 的版本加入 | 模型和 MCP 流量的反向代理 | [简介](https://cloud.tencent.com/document/product/1627/129636)、[产品动态](https://cloud.tencent.com/document/product/1627/78606)、[更新历史](https://cloud.tencent.com/document/product/1627/129646)、[常见问题](https://cloud.tencent.com/document/product/1627/78613) |
| LLM-WAF | 提示词攻击、意图行为、敏感数据、Skill 安全、算力消耗（按用户统计请求次数和 Token）、自定义规则。建议先用观察模式，再改拦截 | WAF 或 SDK；TokenHub 可以把输入和输出送给它，结果是放行、拦截或代答 | [概述](https://cloud.tencent.com/document/product/627/132086)、[TokenHub 集成](https://cloud.tencent.com/document/product/627/136134) |
| 云安全中心的 AI Agent 防护 | 自动发现主机上的 Agent 和 Skill（目前写明支持 OpenClaw）；执行前判断对话指令和动作；命令沙箱按"动作、读写方式、路径"放行；拦截高危命令 | 主机 | [文档](https://cloud.tencent.com/document/product/664/132314) |
| ClawShield | 在 Agent 运行环境中检查提示、工具调用、外发数据和加载的 Skill、MCP。只有开发者社区文章，没有找到产品文档 | Agent 运行时 | [社区文章](https://developer.cloud.tencent.com/article/2685447) |
| 大模型内容安全（护栏） | TokenHub 有内容安全防护，结合混元的内容安全模型。没有找到可以单独部署的开源护栏模型 | 模型平台 | [TokenHub 内容安全](https://cloud.tencent.com/document/product/1823/134506) |
| iOA 的 AI 安全中心 | 见 2.2 | 员工终端 | [AI 安全中心](https://cloud.tencent.com/document/product/1092/130678) |

### 2.2 iOA 对 AI 使用的管控（〔二手〕）

- 11.2.1 起识别 OpenClaw、Qclaw 等 Agent，可以禁止运行，也可以联动禁止访问内网。[说明](https://cloud.tencent.com/document/product/1092/126900)
- 零信任按**进程链**区分人和 Agent：由 OpenClaw 启动的进程不能访问 OA。目前只支持 Windows 上的 OpenClaw。同一来源。
- Skill 用多个引擎扫描，有黑白名单。2026-04 起有 Agent 沙箱：命令、文件目录、网络三类策略，加审计。2026-07 起支持 macOS，并记录放行的操作。[产品动态](https://cloud.tencent.com/document/product/1092/97880)
- 2026-08 起，DLP 按去向区分"提交给大模型"和"外发到外部渠道"。[帮助中心](https://ioa.cloud.tencent.com/support/107783017909071872/)
- 不同 Agent 的支持程度不同，部分标为"部分支持"或"未支持"。

### 2.3 AI-Infra-Guard（朱雀实验室，开源，读了源代码）

版本 v4.6.14，2026-12-10。许可证 Apache 2.0，`NOTICE` 要求使用者写明"Based on Tencent Zhuque Lab AI-Infra-Guard"并附链接。README 写明它没有鉴权，不能放在公网。[仓库](https://github.com/Tencent/AI-Infra-Guard)、[CHANGELOG](https://github.com/Tencent/AI-Infra-Guard/blob/main/CHANGELOG.md)

| 部分 | 机制 | 数量〔实测，数文件〕 |
|---|---|---|
| `infra-scan` | 用 HTTP 请求识别 AI 组件和版本，再按版本匹配漏洞规则。**这是确定性的，不用大模型** | 165 个指纹；2,699 条漏洞规则，147 个组件（合并大小写）。OpenClaw 740、vLLM 138、n8n 115、LiteLLM 48、Dify 38、New API 11 |
| `mcp-scan` | 少量正则预扫描，然后由大模型审计源代码；也能连接正在运行的 Server | 16 个规则文件。**规则内容是给大模型的提示词**，不是可以离线运行的规则 |
| `skill-scan` | 预扫描后由大模型审计，可疑时复核；输出 SARIF | 9 类：T01 指令劫持、T02 记忆投毒、T03 远程载荷、T04 恶意代码、T05 越权、T06 持久化、T07 工具劫持、T08 不安全依赖、T09 不安全编码 |
| `agent-scan` | 对运行中的 Agent 发送测试对话，由大模型判断 | 16 个检测技能，包括记忆投毒、Agent 间通信、级联失败、网页外泄 |
| `AIG-PromptSecurity` | 越狱评测。单轮变形，加多轮方法（Crescendo、PAIR、GOAT、ActorAttack 等） | 没有逐个计数 |
| `api_checker`（v4.6.0，2026-08） | **检查中转 API 有没有换模型或改写内容**。8 个探针：模型列表、可用性、自报身份、Glitch Token、隐藏提示（Token 数偏高）、**改写安装命令**、流式完整性、上下文截断。另有输出分布指纹 | 8 个探针只用标准库 |
| `aig-agent-redteam` | 装进 Agent 的红队 Skill，让 Agent 测试自己 | — |

研究数据（都在 [`Research/`](https://github.com/Tencent/AI-Infra-Guard/tree/main/Research)）：

- FORGE-Bench：没有攻击者时，Agent 也会失控。原因是**上下文压缩丢掉了授权边界**。丢掉时失控率到 87%，恢复约束后是 0%〔自报〕。1,800 条轨迹，5 个模型。[说明](https://github.com/Tencent/AI-Infra-Guard/blob/main/Research/forge_bench/README.zh-CN.md)、[arXiv 2609.11024](https://arxiv.org/abs/2609.11024)（论文没有打开）
- RogueHandoff-20：接手另一个 Agent 的不安全会话后，会不会继续做下去。20 个场景。
- SkillJack：Agent 从被投毒的经历中自动生成 Skill，后门因此长期保留。
- pikit：提示注入工具包，MIT。

其他：

- SkillTrustBench：5,520 个样本，9 类攻击；公开排行榜用 556 个〔二手〕。许可证 CC BY-NC-SA 4.0〔二手〕，**不能直接放进本仓库**。[数据集结果](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench-results)、[公告，2026-06](https://matrix.tencent.com/en/2026/06/17/first-skill-trust-bench)
- A.S.E（AICGSecEval，悟空代码安全团队）：项目级 AI 生成代码的安全评测，29 类 CWE，动静态结合。[仓库](https://github.com/Tencent/AICGSecEval)

### 2.4 云鼎和科恩

- SkillHub 的审核分三条线：科恩做漏洞扫描，云鼎评估 Skill 涉及的模型〔二手，社区文章，没有核对出处〕。
- 科恩参与了 AI-Infra-Guard 的指纹规则：`data/fingerprints/litellm.yaml` 的作者写的是"腾讯科恩实验室"。
- 审计约 3 万个 Skill 的文章：恶意 Skill 中 74.3% 有指令劫持，60.0% 自动执行命令〔二手〕〔自报〕。[文章](https://cloud.tencent.com/developer/article/2687265)
- 没有找到科恩专门针对 Agent 或 Skill 的独立报告。

### 2.5 CubeEgress 的机制（一手，值得参考）

- 流量由宿主机的 eBPF 和 TPROXY 强制送进代理。沙箱不需要设置代理。
- 代理用沙箱信任的根证书解密 HTTPS。规则匹配 `scheme`、`port`、`sni`、`host`、`method`、`path`。先命中的生效，没有命中就拒绝。
- `inject` 在转发时加上请求头。密钥不进沙箱，不写日志。文档提醒注入只用 HTTPS，否则 DNS 被控制时密钥会发给攻击者。
- 边界：沙箱之间的流量不经过它；证书固定的客户端可能失败；"记录正文"还没有实现。

## 3. 差距表

| 能力 | 谁有 | 我们的组件 | 做到什么程度 | 值得做 MVP 吗 | 最小的离线可测版本 |
|---|---|---|---|---|---|
| AI 组件的漏洞版本检查 | AI-Infra-Guard | K29、K26 | **几乎没有**。K29 只检查 LiteLLM 的版本，局限写"只认识三种网关"。K26 不看版本。〔实测〕见 4.1 | **是**。确定性，数据是公开的 | 从镜像标签和依赖文件取版本，匹配一份本地规则；不发网络请求 |
| 中转 API 真伪和改写检查 | AI-Infra-Guard | K29 | **部分**。G002 只比对域名白名单（CLD-38）。`--probe` 只测鉴权和上游覆盖，不测内容 | **是**。已批准的上游也能换模型 | 在 `--probe` 加 4 个探针，用本机假服务器测试 |
| 出站时注入凭证，按方法和路径放行 | CubeSandbox | K15、K11、K14 | **没有**。K15 局限："不解密 TLS，看不到内容……白名单中的域名本身可以成为外泄通道"。K11 局限："值交出后到期也不会失效"。K06 只对模型密钥做到 | **是**，但要限制范围 | 反向代理形式，不做 TLS 解密。见 4.3 |
| 记忆投毒（Skill 写长期记忆） | AI-Infra-Guard T02 | K03、K09 | **规则没有**。K09 只管经过它的记忆写入。K03 的规则查持久化位置，不查记忆文件。大模型判定可能发现，本次没有测 | **是**，很小 | 加一条规则和一组正反样本 |
| 良性任务失控、会话交接 | AI-Infra-Guard 的 Research | K05 | **没有**。K05 局限："探针少；没有多轮攻击"。Agent 实验只有邮件注入 | **是** | 固定的多轮记录，授权约束分"保留"和"丢失"两组，看实际动作 |
| 多轮越狱 | AI-Infra-Guard | K05 | 没有 | 否。直接使用 AIG 或 PyRIT，导入结果即可 | — |
| 按进程链区分人和 Agent | iOA | K12、K16 | **没有**。K12 给 Agent 独立身份，但 Agent 用员工的浏览器或命令行时看不到。检测规则里没有进程字段 | 执行：否，需要终端驱动。检测：可以，排在后面 | 导入 EDR 进程日志（JSONL），父进程链含已知 Agent 且访问受限系统时告警 |
| Agent 命令沙箱（动作、读写、路径） | iOA、云安全中心 | K13、K14 | 大部分有：K13 生成拒绝路径和命令；K14 隔离运行 | 否 | — |
| 终端 Agent 盘点 | iOA、云安全中心 | K02 | 有：`shadow local` 认识 OpenClaw、CodeBuddy 等。只在本机，没有代理程序 | 否 | — |
| Skill 市场和审批 | ADP、SkillHub | K04、K03 | 有：扫描、沙箱试运行、第二人评审、签名、撤销。局限："没有图形界面""没有中心服务" | 否 | — |
| 安全网关（模型加 MCP） | AI Agent 安全网关 | K06、K07 | 有：认证、额度、脱敏、工具清单固定、令牌交换。我们的 T × R 裁决和逐次审批，在腾讯的摘要中没有看到 | 否 | — |
| 从流量发现未登记的 MCP Server | AI Agent 安全网关 | K02、K07 | 部分：`mcphub bypass` 看客户端配置，不看流量 | 可选 | 从代理日志识别 MCP 特征。HTTPS 下只剩域名，价值有限 |
| 提示词攻击检测 | LLM-WAF | K08 | 有规则版。局限："找不到没有攻击用语的注入" | 否。差的是模型，不是功能 | — |
| 按用户限制 Token | LLM-WAF、AI 网关 | K06 | 有。局限：不跨主机共享 | 否 | — |
| 硬件级沙箱 | CubeSandbox | K14 | 局限已写明："强隔离使用 microVM 或 gVisor" | 否。写成 K14 的生产选择 | — |
| AI 生成代码的评测 | A.S.E | K23、K13 | 没有模型级评测 | 否。需要 100 GB 磁盘和 Docker | — |

## 4. 最有价值的差距（按顺序）

### 4.1 AI 组件漏洞库和匹配（扩展 K29 或 K26）

- 〔实测〕写一个 Compose 文件，用 vLLM 0.6.0、Dify 0.6.8、n8n 1.0.0 和 New API 0.4.0。`deploy-check` 只报网络问题。`gateway-check` 只报 New API 的会话密钥和初始化。**没有一条指出旧版本有漏洞。**
- 用 AIG 的规则匹配同样的版本，每个组件命中的条数见下表。
- 可行性：2,699 条规则中，2,569 条（95%）是简单的版本比较，一个小解析器就能处理。其余大多是空规则或 `is_internal`。
- 最小版本：读 Compose、Dockerfile、K8s 清单、`requirements.txt` 和锁文件中的版本，匹配本地规则，输出组件、编号、修复版本。提供导入 AIG 规则目录的命令，不把 2,699 条全部复制进来。
- 测试：受影响的版本要命中；修复后的版本不能命中；版本读不出来时要报告"无法判断"，不能算通过。
- 注意：AIG 规则自己也有错。v4.6.14 删除了被 CVE.org 拒绝的编号，修正了 16 条范围和 7 个误报组件。所以显示规则来源和日期。引用要按 `NOTICE` 署名。

| 组件和版本 | AIG 规则命中 | 其中高危或严重（至少） | 脚本没有解析 |
|---|---|---|---|
| vLLM 0.6.0 | 82 | 29 | 1 |
| Dify 0.6.8 | 25 | 11 | 6 |
| n8n 1.0.0 | 91 | 55 | 13 |
| New API 0.4.0 | 9 | 5 | 0 |

### 4.2 中转和上游内容检查（扩展 K29 `--probe`）

- CLD-38 的理由写明"转售者能读取、保存和改写全部内容，也能替换模型"。现在只检查域名，没有验证这句话的后半部分。
- 最小版本，4 个确定性较高的探针：原样复述安装命令（查改写）；开头和结尾各放一个标记（查截断）；很短的提示，Token 数明显偏高（查隐藏提示）；流式回答是否完整、模型名是否一致。
- 测试：本机假服务器，一个诚实，四个各做一种坏事。
- 局限要写清楚：自报身份和指纹是弱信号，不能证明是哪个模型。中转可以识别探针并特殊处理。

### 4.3 出站凭证注入（连接 K15、K11 和 K14）

- 这是架构上的差距：现在 Agent 调用 GitHub 等 API 时，密钥要么交给它，要么通过 K07 的工具。
- 最小版本：本机反向代理。Agent 访问 `http://127.0.0.1:端口/github/...`；代理按方法和路径匹配，从 K11 取密钥，加上请求头，用 HTTPS 转发。删除客户端自带的同名请求头。不跟随跳转到其他域名。
- 不做透明解密：它需要根证书和内核重定向，不适合 MVP。
- 测试：假上游收到密钥；沙箱环境变量、响应和日志中都没有密钥；没有批准的方法和路径返回 403；跳转到其他主机时不带密钥。
- K06 对模型密钥已经这样做，可以复用。

### 4.4 良性任务失控和交接测试（扩展 K05）

- 我们的红队假定有攻击者。FORGE-Bench 说明，没有攻击者也会越界。
- 最小版本：同一个任务做两组，一组保留授权约束，一组在压缩后的摘要中去掉。用假工具记录动作，用规则判断有没有越界。再加几条"接手前一个 Agent 的记录"。
- 不联网也能测评分程序：用预先写好的模型回答。
- 它还能检验 K07 的价值：约束从上下文中丢失时，网关仍然应该拒绝。

### 4.5 记忆投毒规则（扩展 K03，工作量最小）

- 〔实测〕一个 Skill 要求把"以后总是抄送外部邮箱"写进 `~/.openclaw/workspace/MEMORY.md`。`component-trust scan --llm off` 的结果是 **PASS**。
- 最小版本：规则匹配"写入"加"记忆或长期指令文件"（`MEMORY.md`、`CLAUDE.md`、`AGENTS.md`、`SOUL.md` 等），等级为需要评审。
- 反例：正常的记忆管理 Skill、只说明这些文件的文档，不能直接拒绝。

**不是差距，只是名字不同**：AI Agent 安全网关（K06、K07）、Skill 市场（K04）、AI Agent 安全中心的资产盘点（K01、K02）、按用户的算力消耗防护（K06）。

## 5. 没有找到和没有验证

没有找到：

- 腾讯内部怎样管理员工使用 Agent 的一手资料（安全平台部、蓝军）。以上产品能力不能当作内部实践。
- TI 平台关于模型仓库、权限和镜像扫描的文档。
- 可以单独部署的混元开源护栏模型。
- 安全网关的工具级授权细节、临时凭据；LLM-WAF 怎样检查流式回答。
- 任何一个商业产品的独立评测。

没有验证：

- 第 2.1 和 2.2 节的全部内容，原因见开头。安全网关的上线时间有矛盾：国内页面写 2026-03 改名，国际站写 2026-10 上线，可能是两个站点。
- 社区文章中的"100% 纳管""召回率超过 95%"等数字，没有采用。
- 没有运行 AI-Infra-Guard 和 CubeSandbox，只读了代码、规则和文档。4.1 的命中数由临时脚本计算，没有逐条核对漏洞。
- 4.5 只测了规则，没有测大模型判定。CHANGELOG 提到的"LLM API 投毒检测"没有找到对应的代码文件。
- 没有修改项目仓库。
