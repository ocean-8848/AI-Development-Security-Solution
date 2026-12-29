# 字节跳动 / 火山引擎：AI 基础设施与 AI 安全

> 调研快照，截至 2026-12-26，不再更新。

检索日期：2026-12-26。没有标记 = 打开了原始文件（源代码、README、包文件）。〔二手〕= 只看到搜索摘要或媒体文章。〔自报〕= 厂商自己的数字。

**先说明一个限制**：volcengine.com、docs.byteplus.com、juejin.cn、知乎、arxiv.org 在本环境打不开。所以商业产品的说法大多是〔二手〕。开源项目和安装包（PyPI、npm）读了原文，可信度高。

安装包的地址：
- veadk-python 1.2.4（2026-12）：https://pypi.org/project/veadk-python/ ，下文写作 [VEADK]
- agentkit-sdk-python 0.9.7（2026-12）：https://pypi.org/project/agentkit-sdk-python/ ，下文写作 [SDK]
- @volcengine/agent-sentry 1.15.1（2026-12）：https://www.npmjs.com/package/@volcengine/agent-sentry ，下文写作 [SENTRY]
- trustedmcp 0.0.5（2025-12）：https://pypi.org/project/trustedmcp/ ，下文写作 [TMCP]

## 1. 基础设施

| 类别 | 名称 | 一句话 | 来源 |
|---|---|---|---|
| 模型平台 | 火山方舟（Ark） | 模型调用服务。VeADK 默认的接口是 `ark.cn-beijing.volces.com/api/v3` | [VeADK README](https://github.com/volcengine/veadk-python) |
| 模型网关 | AgentKit Model Gateway | 有提供方、消费者（各有 API Key）、按消费者的模型白名单、按时间窗口的令牌限额、重试和备用模型 | [SDK] `agentkit/sdk/model_gateway/types.py` |
| 模型网关 | API 网关的 AI 网关、边缘 AI 网关 | 放在客户端和模型之间，按规则转发 | 〔二手〕https://docs.byteplus.com/zh-CN/docs/apig/What_is_the_AI_Gateway |
| Agent 平台 | AgentKit | Runtime、Tools、Memory、Knowledge、MCP 五个服务，可分开使用 | [SDK README](https://github.com/volcengine/agentkit-sdk-python) |
| Agent 平台 | Managed Agents | 全托管 Agent 平台，2026-12 发布 | 〔二手〕https://news.10jqka.com.cn/20261217/c682987541.shtml |
| Agent 平台 | Coze Studio、Coze Loop | 开源的低代码 Agent 平台，和评测、观测平台 | https://github.com/coze-dev/coze-studio ，https://github.com/coze-dev/coze-loop |
| Agent 框架 | VeADK、Eino、DeerFlow | VeADK 基于 Google ADK；Eino 是 Go 框架；DeerFlow 是带子 Agent、沙箱和 Skill 的执行框架 | https://github.com/cloudwego/eino ，https://github.com/bytedance/deer-flow |
| 编码 Agent | TRAE、trae-agent | IDE 和企业版；trae-agent 是开源命令行 Agent，可在 Docker 中运行 | https://github.com/bytedance/trae-agent ；企业版〔二手〕https://www.ifanr.com/1649045 |
| MCP / Skill 目录 | 火山 MCP Server 集合、AgentKit MCP 服务和工具集、Skill Space | 云产品的 MCP Server 开源；工具集支持 API Key 和 JWT 两种入站认证。"超过 200 款"〔二手〕〔自报〕 | https://github.com/volcengine/mcp-server ；[SDK]；https://juejin.cn/post/7525375329105772607 |
| 沙箱 | AIO Sandbox | 一个容器里有浏览器、终端、文件、VS Code、Jupyter、MCP。官方示例用 `seccomp=unconfined`；不设 `SANDBOX_API_KEY` 时服务没有认证 | https://github.com/agent-infra/sandbox |
| 沙箱 | veFaaS 云沙箱、SandboxFusion | 前者是 DeerFlow 的一个沙箱后端；后者运行模型写的代码，用于评测 | [DeerFlow 沙箱说明](https://github.com/bytedance/deer-flow/blob/main/docs/guide/sandbox.md)、https://github.com/bytedance/SandboxFusion |
| 身份 | 智能体身份和权限管理平台 | 工作负载身份、用户池、OAuth2 和 API Key 凭证托管、权限检查接口 | [VEADK] `integrations/ve_identity/identity_client.py`；文档存在〔二手〕https://docs.volcengine.com/docs/86848/1963377 |
| 员工端 | ByteClaw（内部）、ArkClaw（对外） | 字节 2026-03 发布内部 OpenClaw 安全规范，并给员工一个合规版本，有统一认证和权限管理 | 〔二手〕https://technode.com/2026/03/18/bytedance-issues-internal-openclaw-security-rules-launches-byteclaw/ |

## 2. 安全产品与能力

总框架叫 AI Trust：模型可信、智能体可控、智能化安全运营三层。2026-05 发布，2026-12-17 升级〔二手〕（https://finance.eastmoney.com/a/202605273751455079.html ，https://news.10jqka.com.cn/20261217/c682998370.shtml ）。

| 名称 | 具体做什么，在哪里执行 | 开源 | 来源 |
|---|---|---|---|
| AgentSentry | 2026-09 发布。把身份与权限、智能体安全、AI 助手安全三个产品合到一个入口。有自然语言写的拦截规则、DLP、行为链路审计。2026-12 新增数据流转追踪 | 否 | 〔二手〕https://news.qq.com/rain/a/20260901A09QR600 ，https://www.pingwest.com/w/316990 |
| AgentSentry 的 OpenClaw 插件 | 在 Agent 进程内的 7 个钩子上执行：`before_dispatch`、`before_prompt_build`、`before_tool_call`、`after_tool_call`、`before_agent_finalize`、`llm_input`、`agent_end`。把内容发到云端判断。上报 Skill、MCP、插件和工具清单，并上传 Skill 文件做扫描 | 包可下载，没有找到源码仓库；`package.json` 没有许可证 | [SENTRY] `README.md`、`openclaw.plugin.json`、`bundle.js` |
| 同上，失败时的行为 | DLP 默认 **fail-open**。连续失败 3 次后熔断，跳过检查，定时探测恢复。输入 DLP 默认只加提示（`marker_only`），不拦截 | — | 同上 |
| AgentSentry V3（VeADK 内） | 只在用户输入和工具调用前检查。网络失败时返回"服务不可用"，即 fail-closed。但返回正常而判定字段无法解析时放行 | 客户端开源（Apache-2.0） | [VEADK] `tools/builtin_tools/agentsentry_v3.py` |
| 大模型应用防火墙（LLM Shield） | 小模型加大模型，识别注入、敏感数据和资源滥用，可脱敏或替换。VeADK 在模型前后、工具前后四个点调用 | 服务否；客户端是 | 〔二手〕〔自报〕https://news.mydrivers.com/1/1037/1037979.htm ；[VEADK] `content_safety/` |
| VeADK 内容安全判定 | 用一组是非题让判定模型打分，超过阈值就拦截。题目包括注入、凭证窃取、工具滥用、内网访问、破坏性操作 | 是 | [VEADK] `content_safety/config.py` |
| Agent 授权检查 | 从令牌取出用户和**嵌套的委托链**（RFC 8693 的 `act`），把"用户、动作、Agent、原始调用者列表"一起交给服务判断。没有链时拒绝 | 客户端是 | [VEADK] `agent_authorization.py`、`utils/auth.py` |
| AI 安全网关 | 放在办公网出口。代理、端侧插件、旁路镜像三种接入。识别敏感数据，按密级选模型。旁路能发现没装插件的设备 | 否 | 〔二手〕https://zhuanlan.zhihu.com/p/2091955265356699543 ，https://readhub.cn/topic/8x5s9DIPeEj |
| 红黄绿分级 | 红区核心数据放自建环境；黄区用 AICC 密态推理；绿区用公有云模型 | 方法 | 〔二手〕https://news.10jqka.com.cn/20261217/c682998370.shtml |
| 飞连 / SealSuite 的 AI 安全 | 终端客户端盘点 Agent、禁用 Agent（拦截进程启动）、检查 Skill、静默安装插件，拦截 Agent 访问文件、网络和注册表。记录留 180 天。公测 | 否 | 〔二手〕https://docs.byteplus.com/en/docs/sealsuite/configuring-agent-behavior-guardrails-policy ，https://docs.byteplus.com/en/docs/sealsuite/agent-asset-inventory-and-control |
| AICC（Jeddak）机密计算 | 模型在可信执行环境中推理，客户端先验证远程证明 | 服务否 | 〔二手〕https://toolin.ai/blog/volcengine-ai-trust-security |
| Trusted MCP | 替换 FastMCP。请求和响应端到端加密。在机密环境中还验证远程证明，并把一次性随机数和公钥绑定到证明。在普通环境中只有加密，没有证明 | 是（MIT） | https://github.com/volcengine/AICC-Trusted-MCP ；[TMCP] |
| AgentArmor（论文） | 把 Agent 的执行记录变成程序依赖图，用类型系统检查数据从哪里来、流到哪里。AgentDojo 攻击成功率约 3%，可用性下降约 1%〔自报〕。不同版本的数字不同 | 没有找到代码 | 〔二手〕https://arxiv.org/abs/2508.01249 （2025-08，v3 2025-11） |
| vArmor | K8s 容器加固：AppArmor、BPF、Seccomp，再加 Envoy 边车做出站控制。能默认拒绝，按 SNI、方法和路径匹配，解密指定域名，防域前置，**在代理处注入密钥请求头**，让容器拿不到密钥。README 写明用于 AI Agent | 是（Apache-2.0） | https://github.com/bytedance/vArmor ，[CRD](https://github.com/bytedance/vArmor/blob/main/config/crds/crd.varmor.org_varmorpolicies.yaml) |
| DeerFlow Guardrails | 每次工具调用前调用一个可替换的 `GuardrailProvider`。出错时默认拒绝。自带的只有按名称的白名单 | 是 | [GUARDRAILS.md](https://github.com/bytedance/deer-flow/blob/main/backend/docs/GUARDRAILS.md) |
| DeerFlow SkillScan | 安装和 Agent 自己写 Skill 时，先规则扫描，再用大模型扫描 | 是 | [CONFIGURATION.md](https://github.com/bytedance/deer-flow/blob/main/backend/docs/CONFIGURATION.md) |
| Elkeid | 主机、容器、K8s 的入侵检测 | 是（部分） | https://github.com/bytedance/Elkeid |
| Agent Miner | 多 Agent 审计其他 Agent 项目，报告 15 个以上漏洞、7 个 CVE〔自报〕 | 没有找到仓库 | 〔二手〕https://besthub.dev/articles/volcano-engine-unveils-agent-miner-and-boardsentinel-at-black-hat-asia-2026-2bd89a8c0f5f |
| IDC 评估 | IDC 2026-04 评测 13 家智能体威胁检测厂商，火山引擎在内。"总分第一"是厂商文章的说法 | — | 〔二手〕〔自报〕https://my.idc.com/getdoc.jsp?containerId=CHC53616626 ，https://zhuanlan.zhihu.com/p/2030951997487235885 |

字节自己的产品也出过问题：

- Coze Studio 0.5.1 及更早有多个漏洞：注册用户可在工作流代码节点执行命令（CVE-2026-77934）、SQL 注入（CVE-2026-7023）、跨空间访问工作流（CVE-2026-77935）、插件地址可打内网（CVE-2026-92795）。〔二手〕https://nvd.nist.gov/vuln/detail/CVE-2026-7023 ，https://feedly.com/cve/vendors/coze 。各来源的修复版本不一致。
- Coze Studio 的默认部署：数据库密码默认 `root` 和 `coze123`；镜像用 `latest`；默认开放注册；调试配置 `CODE_RUNNER_TYPE="local"`。[docker-compose.yml](https://github.com/coze-dev/coze-studio/blob/main/docker/docker-compose.yml)、[.env.example](https://github.com/coze-dev/coze-studio/blob/main/docker/.env.example)、[.env.debug.example](https://github.com/coze-dev/coze-studio/blob/main/docker/.env.debug.example)
- TRAE：恶意仓库的 `.trae/rules/project_rules.md` 能让 Agent 读 `.env` 并外发。〔二手〕https://mindgard.ai/blog/the-growing-risk-of-ai-ides-as-a-breach-vector
- DeerFlow 自己写明：网关管理员等同于能在宿主机执行代码。[security.md](https://github.com/bytedance/deer-flow/blob/main/docs/guide/security.md)

## 3. 差距表

"我们的代码"指 `products/` 的源代码。引号中是我们自己写的局限或部分做到的说明。

| 能力 | 谁有 | 我们的组件 | 做到多少 | 值得做 MVP 吗 | 最小版本（能离线测试） |
|---|---|---|---|---|---|
| 数据流转追踪：读到的敏感数据流到哪个工具 | AgentSentry、AgentArmor | K07、K16 | `gate.py` 只跟踪信任等级（T），矩阵是 T × R，**没有数据等级**。K16 的 UC-02 能发现"读敏感数据后外发"，但"批处理，不是实时" | **是**。我们只防"坏内容进来"，没有在网关实时防"敏感数据出去" | 见第 4 节第 1 项 |
| 多跳委托链 | 火山身份平台、VeADK | K12 | IAM-23："没有委托链"。`identity.issue` 只写一层 `act` | **是**。控制已写明"必须"，没有产品做到 | 见第 4 节第 2 项 |
| 在 Agent 进程内拦截内置工具 | AgentSentry 插件、VeADK、DeerFlow | K07、K03 的 Hook、K06 的 LiteLLM 插件 | AGT-07："不拦内置工具和直连"。K03 的 Hook 只管组件安装和配置修改 | **是**。给开源项目写适配，不重写 | 见第 4 节第 3 项 |
| 开源 Agent 平台的部署检查 | （这是他们产品的弱点） | K26、K27 | K27："只支持 Dify 和 n8n"。K26 不认识 Coze Studio、AIO Sandbox、DeerFlow | **是**，工作量小 | 见第 4 节第 4 项 |
| 出站到 L7：看 SNI、代理处注入密钥、防域前置 | vArmor | K15 | "不解密 TLS，看不到内容"；"强制流量经过代理要靠防火墙、网络策略或 K14 沙箱" | **部分**。导出 vArmor 策略；不自己做解密 | 见第 4 节第 5 项 |
| 提示词防火墙 | LLM Shield | K08 | 有。"8 个探针 × 4 种变形，仍漏过 15 / 32" | 否。差的是模型和数据，不是功能 | 可以用 K05 加样本 |
| Skill 和 MCP 扫描 | AgentSentry、DeerFlow | K03、K04 | 有 | 否，同一件事 | — |
| 按密级选模型（红黄绿） | AI 安全网关 | K06 | 有："按数据等级选择模型。超过模型上限的内容不发送" | 否，换了名字 | 可在手册中引用这个分区说法 |
| 模型网关的消费者、白名单、令牌限额、备用模型 | AgentKit | K06 | 有 | 否 | — |
| 旁路镜像发现没装插件的设备 | AI 安全网关 | K02 | 能读代理、DNS 日志；没有镜像流量 | 否。加密后镜像只看到域名，与 DNS 日志差不多 | — |
| 终端上禁用 Agent、拦截文件和进程 | 飞连 / SealSuite | K13，K15 | K13 只生成和检查配置 | 否。需要终端驱动，应采购 | — |
| 机密推理和远程证明 | AICC、Trusted MCP | 没有 | 没有 | 否。要专用硬件；离线只能测假证明，会给人错误的安全感 | 只在手册写选型问题：证明是否绑定随机数和公钥，谁验证 |
| 用判定模型逐条打分 | VeADK、DeerFlow | K08 的大模型判断 | 有类似能力 | 否。规则和模型分工已有 | — |
| Agent 审计 Agent 项目 | Agent Miner | K20 | 有多模型审计 | 否。对方代码未公开，无法比较 | — |

## 4. 最值得做的差距（排序）

**1. K07 增加数据等级和流向追踪。**
- 现在的矩阵只问"内容可信吗"。一个可信的会话读了 L4 客户数据，再调用 R1 的内部发布工具，矩阵看不出数据等级。
- 做法：策略里给工具写 `result_data`（返回的最高等级）和 `accepts`（目的地可收的最高等级）。会话记住最高等级。再对返回值中 K10 识别出的敏感字段和较长的文字片段做带密钥的哈希，调用时在参数里查找，得出"这个参数来自哪次读取"。超限就拒绝或请人确认，并写一条流向事件。
- 离线测试：读客户表后，把手机号放进外发参数，应拒绝；换成无关文字，按会话等级请人确认；去掉功能，测试失败。
- 局限要写明：模型改写后片段匹配不到，只能靠会话等级兜底。会话等级会造成误拦。

**2. K12 支持多跳委托。**
- 做法：带着上一跳令牌换新令牌，写成嵌套的 `act`。每一跳的范围只能变小，有效期不能变长，限制最大跳数。资源可以要求"链上每个 Agent 都在允许名单中"。链上任一 Agent 被吊销，令牌就失效。
- 离线测试：用户 → A → B 成功并能还原全链；B 要更大的范围应拒绝；吊销 A 后 B 的令牌失效；第 4 跳拒绝。
- 不要照抄 VeADK 的 `extract_delegation_chain_from_jwt`：这个函数只解码，不验签。它依赖令牌来自可信服务。

**3. 把 K07 的裁决变成别人可以调用的接口，先接 DeerFlow。**
- 这符合"在大家都用的开源产品上补充"。DeerFlow 有稳定的 `GuardrailProvider` 接口，自带的只有名称白名单，没有信任等级、参数规则、预算和人工批准。
- 做法：一个 Python 类，实现 `evaluate` 和 `aevaluate`，内部调用 K07 的裁决，映射工具名称。"需要确认"先返回拒绝并给出批准编号。出错即拒绝。
- 离线测试：不需要安装 DeerFlow。用接口的数据类构造请求：`bash` 外发应拒绝，读文件应放行，K07 状态库不可用时应拒绝，子 Agent 与父会话共用信任等级。
- 注意：这个接口只在调用前触发，拿不到工具返回值。要降低信任等级，需另找返回后的位置。这一点没有验证。

**4. K26 和 K27 认识 Coze Studio 和 AIO Sandbox。**
- 部署检查规则：默认数据库密码、开放注册、`CODE_RUNNER_TYPE=local`、`latest` 镜像、有漏洞的版本；沙箱没有 `SANDBOX_API_KEY`、`seccomp=unconfined`、端口绑定到全部网卡；DeerFlow 的 `BIND_HOST=0.0.0.0`。
- 离线测试：以官方 compose 文件为坏样本，改好后为好样本。
- 工作流内容审计后做：Coze Studio 的导出格式没有查证。

**5. K15 导出 vArmor 策略，并核对 SNI。**
- 做法：把 `egress.yaml` 转成 `networkProxyRawRules`（`defaultAction: deny` 加域名和端口）。这样补上"强制流量经过代理"的缺口，由成熟项目执行。另外，K15 可以读 TLS 握手中的 SNI，与 CONNECT 的域名不同就断开，不用解密。
- 离线测试：用仓库中的 CRD 校验生成的 YAML；用录制的 ClientHello 测试一致、不一致、没有 SNI 三种情况。
- 限制：没有集群就不能证明真的拦截，只能写"已生成，未在集群验证"。加密的 ClientHello（ECH）看不到真实域名。

## 5. 没有找到 / 没有验证

**没有找到**
- AgentArmor、Agent Miner 的代码仓库。
- AgentSentry 插件的源码仓库；数据流转追踪的实现方法。
- 火山身份平台使用什么策略语言。没有证据说明是 Cedar。
- TRAE 企业版的沙箱实现、命令白名单、MCP 管控的可靠资料。
- 扣子商业版的插件审核机制。
- 字节内部 OpenClaw 规范原文。只有媒体转述。
- 字节内部怎样实际使用这些产品。对外产品不等于内部做法。

**没有验证**
- 没有运行任何字节的产品或安装包，只读了文件。
- 防火墙的 97% 识别率、AgentArmor 的攻击成功率、IDC 排名都没有独立证据。
- Coze Studio 的 CVE 只看到摘要，没有核对官方公告和修复版本。
- AI 安全网关、AgentSentry 平台、SealSuite、AICC 的官方文档都没有打开。
- 我们自己一侧：读了产品页，以及 `gate.py`、`identity.py`、`hook.py`、`egress.py`、`detections.yaml` 的相关部分，没有运行测试。
