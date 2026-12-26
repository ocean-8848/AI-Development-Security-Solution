# ADSS 还缺什么：57 个候选差距的核对结果

> 调研快照，截至 2026-12-26，不再更新。

- **对照的版本**：`main` 的提交 `d2e6cb9`。
- **问题**：企业因为使用 AI 而遇到的每个安全场景，ADSS 有没有能达到目标的办法。办法可以是开源工具、开源工具加规则，或自己写。
- **方法**：六个 AI 分析者从不同角度提出 80 条，合并成 57 个候选。另外三个 AI 分析者逐条反驳：重跑命令，读代码，打开开源项目的页面。没有第三方复核。
- **结果**：34 个成立，23 个只有一部分成立，没有一个被完全推翻。有 1 个不必做。其中 48 个由反驳者自己复现或读到证据。很多候选的优先级和方案在反驳时被改小。
- **没有做**：没有安装或运行任何推荐的开源工具。工具的能力来自官方文档、源码和仓库文件。工作量是估计。
- 本文是分析，不定义控制要求，没有修改任何工具。

标记：**实测**表示用自造样本运行过。工作量：小是一两天，中是一周左右，大是更长。

## 1. 结论

1. **控制写得很全，缺的是能用的办法。** 323 条控制中，32 条完全做到，197 条部分做到，94 条没有产品。
2. **最急的不是加功能，而是修"误报的通过"。** 有几项检查对有问题的配置显示"通过"。多数修复是小改动。
3. **四项平台服务都有好的核心逻辑，但都停在一台机器上。** 不需要自己写市场网站、扫描平台或包代理。每一项都有更小的接法。
4. **研发场景很强，非研发场景很弱。** 财务、人事、销售的 AI 多在 SaaS 内部、云到云授权和 Windows 电脑中，这些位置现在没有检查点。

## 2. 第 0 批：检查说"通过"，实际不是

这一批先做，因为其中多数会让人误以为安全。前四项由主分析者再次复现。

> 2026-12-27：11 项都已修复，每项有会失败的测试。改变了哪些结果，见 `tools/README.md` 的行为变化表。

| # | 问题 | 证据 | 修法 | 工作量 |
|---|---|---|---|---|
| 0-1 | 有严重漏洞的 LiteLLM 通过检查。1.109.0 至 1.114.0 之间也有受影响的版本，只提高最低版本不够 | 实测：`v1.112.2` 得到"通过"。`repository` 命令还建议 1.108.31 升级到 1.112.2，而它同样有漏洞。公告：[GHSA-6g5v-v6mm-qqfv](https://github.com/BerriAI/litellm/security/advisories) | 版本表改成按段写受影响的范围；数据来源增加各网关仓库自己的公告，OSV 没有收录这两条；补上 Portkey、agentgateway 和 ContextForge | 小 |
| 0-2 | LiteLLM 把配置放进数据库时，仍显示"通过" | 实测：`STORE_MODEL_IN_DB: "True"` 没有任何提示。真正生效的模型和护栏在数据库中 | 发现这个开关时写"数据库中的配置没有检查"，转人工 | 小 |
| 0-3 | LiteLLM 的 MCP 网关配置没有检查 | 实测：未锁定版本的 `npx`、`true_passthrough`、`allow_all_keys` 都没有发现 | 读取 `mcp_servers`，交给 `component-trust` 已有的 MCP 检查，再加三条规则 | 小 |
| 0-4 | 部署检查看不见 RayCluster、InferenceService、PyTorchJob 和 Argo Workflow | 实测：特权 RayCluster 得到"✅ 通过，0 条发现"。写成 Deployment 时能报出 | 在任意层级查找 Pod 规格；不认识的种类写明名称，转人工 | 小 |
| 0-5 | 检测告警离不开本机；审计日志删掉末尾仍通过校验 | 实测：40 次拒绝产生 4 条告警，出口文件没有生成。10 条日志截到 2 条，校验通过 | 合入分支 `fix/alerts-leave-and-false-pass` 的 `07093f6`；校验时比较上次的条数和末尾哈希；用 OpenTelemetry Collector 送到公司的 SIEM | 小 |
| 0-6 | Skill 在 `--llm off` 时得到 PASS，没有提示"没有让大模型判断" | 实测。npm 包在同样条件下会转人工 | 与 npm 包一致，最多转人工；同时改 README 的示例 | 小 |
| 0-7 | `development-review prototype` 放过把模型回答送进 Shell 和 `eval` 的代码 | 实测：结果是"通过"。同一产品的 `coding-standard scan` 能拒绝 | 直接调用现有的编码规则 | 小 |
| 0-8 | 基线的 `extra` 字段被接受，但是不起作用 | 实测：加上以后 15 个输出文件不变，没有提示 | 真正合并，或者删除字段并报错 | 小 |
| 0-9 | 公司动作规范没有下发途径 | 实测：不设 `TOOL_CALL_NORMS` 时，上传到 file.io 没有记录。基线不下发这个变量 | 基线增加规范字段，把文件和变量一起下发 | 小 |
| 0-10 | Agent 在一条命令中提交并推送密钥，Hook 没有反应 | 实测：扫描命令能识别同一个令牌 | 遇到 `git commit` 和 `git push` 时，扫描将要发出的内容 | 小 |
| 0-11 | 模型文件扫描显示"通过"，没有说来源未核对；AI-BOM 没有模型哈希 | 实测；`bom()` 的说明写有哈希，代码没有输出 | 写明"没有核对来源"；补上哈希；再接 OpenSSF model-signing | 小 |

**同时改掉的说法**：

- 第 01 章 3.4 节写 K30 能"导出全公司的扩展和连接器授权"。K30 没有这个功能。来源是 `handbook/tools/layers.mjs`。
- SCM-14 写成没有产品，但 K13 已生成禁用安装脚本的配置，应为部分做到。
- PDL-08、PDL-21 写成"不实现"，但 K07 的策略已支持来源等级。补样例和测试后，可改为部分做到。
- P01 写采集器只支持 macOS，代码已有 Linux 目录表。
- P09 的 Envoy AI Gateway 已改名 Agent Router。
- `tools/deploy/pilot` 使用 Caddy 2.10，官方在 12 月 24 日公布了影响它的高危漏洞。这份配置看来不直接触发，仍应升级。

## 3. 四项平台服务

| 服务 | 已有 | 阻碍试点的原因 | 最小的做法 | 不采用 | 工作量 |
|---|---|---|---|---|---|
| **插件、MCP、Skill 市场** | 提交、扫描、两人评审、签名、按角色安装、回滚 | 登记库在一台电脑上，其他电脑收不到撤销（实测）；只收 Skill，标准插件和 MCP 被拒绝（实测） | 用公司 Git 作市场：批准后由程序写入 `marketplace.json`；撤销时删除条目并强制移除；登记库增加插件和 MCP 两类；用 `endpoint-inventory` 核对是否真的消失 | 自己写网站。SkillHub 只看到管理 Skill，也没有看到移除已安装副本的说明 | 中 |
| **扫描服务** | 规则加大模型扫描，结论按内容哈希保存 | 结论只在本机：A 电脑禁用的包，B 电脑回答"没有检查过"（实测）；没有流水线模板；不能读外部扫描器的结果（实测） | 结论导出成签名文件，由 Git 或 MDM 下发；增加 GitHub 和 GitLab 模板；增加 SARIF 导入，先接 Cisco skill-scanner，它只能加严 | 先不建队列和数据库。要求分钟级生效时再建 | 中 |
| **模型密钥托管** | 授权、租约、停用、待吊销清单、凭证代理、Vault KV v2 | 不能在提供方吊销；不能按平台列出密钥；没有测过 OpenBao | 先做两家的吊销和读回；密钥登记"放在哪些平台"；用 LiteLLM 的自定义密钥管理器读取密钥库；测试再对 OpenBao 运行一遍 | Anthropic 的自动轮换：管理接口不能新建密钥，改用工作负载身份联合 | 中 |
| **AI 网关** | 流式工具拦截、护栏、按人停用 key，用真实的 LiteLLM 测过 | 没有一套能直接启动的部署；员工没有命令能用公司登录换短期令牌；CI 跳过真实网关的测试 | 在 `tools/deploy/` 新增一份 AI 网关部署：LiteLLM、PostgreSQL、反向代理和护栏；增加 `company-login token`，接 LiteLLM 的自定义认证；每周用真实容器测试，跳过算失败 | 第一版不加 Redis、Helm 和 OpenBao | 中 |

再加一项同类的服务，**包代理**：Verdaccio 6 自带的过滤器已有冷静期和阻断。只要部署配置，再把 `component-trust package` 的禁用名单导出成它的规则。现在的冷静期写在员工电脑上，员工能改。先锁定 6.x：7.x 对已缓存的包处理不同。

## 4. 没有办法或办法很弱的场景

| 场景 | 现在 | 用什么达到目标 | ADSS 要写的 | 优先级 | 工作量 |
|---|---|---|---|---|---|
| **员工把邮箱、网盘授权给外部 AI 应用** | 有要求 USE-05、USE-14，没有工具。数据从云到云，不经过网关和电脑 | 列出和撤销：Google 用 GAM，微软用 Graph。预防：Prowler 或 Maester 检查"用户能否自行同意" | 导入授权清单，认出 AI 应用，与批准清单比较，撤销后复查 | P0 | 中 |
| **Windows 电脑** | 采集器不支持 | Fleet 的 `ai_tools` 表，文档写明支持三种系统，能列出 MCP、Agent、编辑器和浏览器扩展 | 把 Fleet 的结果转成现有快照。没有的字段写"不知道" | P0 | 小 |
| 浏览器中的 AI 扩展 | 采集器不查，也不说明没有查（实测） | 同上；或读取 Chrome 和 Edge 的扩展清单 | 随上一项导入 | P1 | 小 |
| SaaS 内的 AI：Microsoft 365 Copilot、Gemini、Agentforce、飞书、钉钉 | 只能靠合同和控制台 | Copilot Studio 用 Maester 的 10 项现成测试；Microsoft 365 先限制过度共享。其他几家没有找到开源检查 | 结果导入资产登记；一页人工核对清单 | P1 | 中 |
| 低代码平台上的 Agent | 只能检查 Dify 和 n8n 的导出文件 | 平台的管理接口 | 先列出应用、负责人、是否公开。不逐个写解析器 | P1 | 中 |
| 智能问数、数据 Agent | 没有场景。读取工资表的 SQL 没有识别（实测），网关仍按工具等级裁决 | 边界放在数据库：本人身份加行级策略。再用 sqlglot 检查语句 | 场景、PostgreSQL 样板、表的白名单和数据等级 | P1 | 中 |
| 公网上的 AI 服务和员工应用 | 有"公网暴露数"指标，没有写用什么查 | subfinder 加 nuclei，已有 Dify、n8n、Ollama、vLLM、LiteLLM、MCP 等模板 | 限定范围的说明；结果与资产登记比较 | P1 | 小 |
| 图片、扫描件和 PDF | 全部转人工，方向正确，但是使用量大 | RapidOCR，在沙箱中解析 | 提取文字后送进现有检查；没有把握时仍转人工 | P1 | 中 |
| 上线前测试真实的 AI 应用 | 只能测模型 | promptfoo | 双客户越权的固定判定；结果导入现有基线 | P1 | 中 |
| 自建 MCP Server | 有扫描和网关，没有样板和行为测试 | 官方 conformance 测协议 | 最小样板；双用户越权测试 | P1 | 中 |
| 自托管个人 Agent（OpenClaw 类） | 能发现，不报告危险设置（实测） | 它自带的 `security audit --json` | 转换结果；写明办公电脑默认不允许 | P1 | 小 |
| 供应商的下级供应商出事 | 问卷要求列出，不能反查 | — | 资产卡片加供应商和子处理者；没有填写的列为"不知道" | P1 | 小 |
| 面向公众的 AI | 有个人限额，没有访客样板 | 把短期访客令牌当作 `user`，用现有限额；入口按 IP 限速 | 样板和测试 | P1 | 小 |
| 训练数据准入 | 资产登记没有数据集类型 | 现有的敏感数据检查 | 数据集类型；没有批准的数据不能训练出可批准的模型 | P1 | 小 |
| 厂商的部分入口不读电脑上的策略 | 没有提示 | Claude 文档写明：完整虚拟机中的 Cowork、远程 Cowork、Claude Tag | 一张"入口和策略来源"表；基线输出时提醒 | P1 | 小 |

## 5. 已有控制，执行还可以绕过

| 差距 | 纠正后的情况 | 最小的做法 | 优先级 | 工作量 |
|---|---|---|---|---|
| Agent 不走网关，直接联网 | 有探测命令和写法样本，没有可用的部署配置 | Compose 内部网络、NetworkPolicy、按用户限制的 nftables；探测命令增加目标参数 | P1 | 中 |
| 代码平台没有强制独立评审 | GitLab 已读写三项设置，不含批准规则；GitHub 没有 | GitHub 用 OpenSSF Allstar 和 Scorecard；GitLab 扩写现有适配器 | P1 | 中 |
| 知识库相信调用方传入的用户名 | 已写明是前提。接口可以读出别人的文档（实测） | 用户只取自公司登录令牌；提供 pgvector 加行级安全的样板 | P1 | 中 |
| 编码 Agent 没有打开遥测 | 基线没有生成（实测）。DEV-16 是必须 | 写进托管设置，不采集提示原文；终端先写三条规则 | P1 | 中 |
| 集群中没有准入控制 | 只有 CI 检查 | 先用 Kubernetes 自带的 Pod Security，它检查最终的 Pod。做不到的再用 Kyverno 和 Falco | P1 | 中 |
| 中文姓名和地址识别不出 | 判为 L1（实测）。金额单独出现不算个人信息 | 先加两条中文规则，再接可选的第二识别器 | P1 | 中 |
| 写操作没有预演和防重复 | 已写明不实现 | 策略增加"先成功调用某工具"和"幂等参数"两个字段 | P1 | 大 |
| 停止开关不跨主机 | 试点只允许一个副本，所以不是误报 | 真要多副本时再换 PostgreSQL；外部吊销用签名 Webhook 加回执 | P1 | 大 |
| 模型回答整条送进 SQL 或请求地址 | 规则能查 Python 的 Shell 和 `eval`，查不到这两种 | 用 Opengrep 写一小组数据流规则 | P1 | 中 |
| 读过机密后对外发布 | 示例基线对 `curl` 会询问 | 发布只经 `tool-gateway`；Hook 只记录本会话的最高等级 | P1 | 中 |
| 直连的远程 MCP 修改工具描述 | 经过网关时能发现 | 客户端只允许连公司网关；确需直连时定期重查 | P1 | 小 |
| 编辑器扩展不能阻止 | 能盘点 VS Code 和 Cursor 的扩展 | 基线生成 VS Code 的扩展白名单 | P1 | 小 |
| 没有诱饵凭证 | 检测规则和告警已有，没有发放和登记 | 网关签发没有权限的假密钥，看到它就告警 | P1 | 小 |
| Agent 式攻击没有检测用例 | 第 23 章已有介绍，四条研究动态的行动待处理 | 指向 CISA 和 Elastic 的规则，由企业的 SIEM 执行；加一个剧本 | P1 | 小 |

## 6. 可以等

**P2，有对应业务时再做**：语音和电话 Agent；桌面操作 Agent 的权限盘点；系统自带 AI 的 Apple 配置；冒名求职者；个人信息删除清单；音视频标识；监管时限表；陪伴类产品的危机干预；没有完成员工告知就不能启动监测；网关故障演练；强制 gVisor；选型资料的归档提醒；A2A 的身份要求；生成代码的许可证检查；Notebook 的规则检查。

其中两项有法规日期，要先判断是否适用：

- 欧盟《网络韧性法》的报告义务从 2026-09-11 起适用，只针对在欧盟销售数字产品的制造者。
- 《人工智能拟人化互动服务管理暂行办法》2026-07-15 施行，只针对提供持续性情感互动的服务。

**不必做**：机器人和人身安全，已定为范围之外。带 AI 的摄像头和录音设备，在 T03 加五个问题即可。

## 7. 与 ai-security-101 对照

那个项目讲知识，ADSS 给办法，所以不搬章节。它帮助发现了集群自定义资源、个人 Agent 配置、应用红队、数据集准入、模型签名、诱饵和 MCP 行为测试这几项差距。

组件扫描、编码 Agent 控制、AI 网关、密钥、检测处置和终端盘点，ADSS 相当或更深。攻击原理、训练营、法规解读和研究方法只适合留在知识手册。

## 8. 建议的顺序

| 批次 | 内容 | 完成的标准 |
|---|---|---|
| 0 | 第 2 节全部 | 每个样本先变成会失败的测试，再修好 |
| 1 | 四项平台服务和包代理 | 第二台电脑能安装，撤销后组件消失；流式回答中的假密钥到不了客户端；停用后旧密钥被提供方拒绝 |
| 2 | 第 4 节的 OAuth 授权和 Fleet 导入，再做其他 P1 | 撤销一个授权后复查不再出现；一台 Windows 电脑出现在 `affected` 的结果中 |
| 3 | 第 5 节，先做"直接联网"和"代码平台" | 从 Agent 的位置直连全部失败；追加提交后，旧批准失效 |
| 4 | 智能体系统的安全验收，设计和分步见 [agentic-acceptance-2026-12-26.md](agentic-acceptance-2026-12-26.md)。第一步只依赖第 0 批，可以和第 1 批同时做 | 嘴上拒绝、实际已执行动作的智能体不能通过；没有工具端记录时，结论是"无结论" |

选型时要避开：`docker/mcp-gateway`、Fides、MinIO、LLM Guard 和 Daytona 的开源仓库都已归档（2026-12-26 用 GitHub 接口核对）。Vault 是 BUSL 1.1，不是开源许可证，OpenBao 是 MPL-2.0。

## 9. 没有验证的部分

- 没有真实的 LiteLLM 1.115、OpenBao、Fleet、Maester、Verdaccio、promptfoo、Kyverno、Microsoft 365、Google Workspace 和 Windows 环境。
- 强制移除插件、LiteLLM 自定义认证和自定义密钥管理器，只读过文档或源码。
- 实测都关闭了大模型。打开后，代码和组件的检出会更高。
- "没有找到"表示用中英文关键词搜索没有命中，不表示一定不存在。

## 10. 主要来源

2026-12-26 打开：[LiteLLM 安全公告](https://github.com/BerriAI/litellm/security/advisories) · [LiteLLM MCP 护栏](https://docs.litellm.ai/docs/mcp_guardrail) · [LiteLLM 自定义认证](https://docs.litellm.ai/docs/proxy/custom_auth) · [LiteLLM 自定义密钥管理器](https://docs.litellm.ai/docs/secret_managers/custom_secret_manager) · [Claude Code 插件市场](https://code.claude.com/docs/en/plugins/host-marketplace) · [Claude Code 托管设置](https://code.claude.com/docs/en/managed-settings.md) · [Claude Code 监控](https://code.claude.com/docs/en/monitoring-usage) · [Anthropic 管理接口](https://platform.claude.com/docs/en/manage-claude/admin-api) · [OpenAI 接口定义](https://github.com/openai/openai-openapi) · [OpenBao](https://github.com/openbao/openbao) · [Verdaccio 过滤器](https://www.npmjs.com/package/@verdaccio/package-filter) · [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) · [Fleet ai_tools 表](https://github.com/fleetdm/fleet/blob/main/schema/tables/ai_tools.yml) · [GAM](https://github.com/GAM-team/GAM) · [Prowler](https://github.com/prowler-cloud/prowler) · [Maester 的 Copilot Studio 测试](https://github.com/maester365/maester/tree/main/tests/maester/copilot-studio) · [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) · [MCP conformance](https://github.com/modelcontextprotocol/conformance) · [promptfoo](https://github.com/promptfoo/promptfoo) · [Allstar](https://github.com/ossf/allstar) · [Pod Security 标准](https://kubernetes.io/docs/concepts/security/pod-security-standards/) · [Opengrep](https://github.com/opengrep/opengrep) · [model-signing](https://github.com/sigstore/model-transparency) · [CRA 报告义务](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting) · [拟人化互动办法](https://www.gov.cn/gongbao/2026/issue_12806/202606/content_7072472.html)
