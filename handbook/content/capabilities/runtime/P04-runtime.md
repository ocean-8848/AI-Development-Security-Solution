# P04 运行时产品

> 适用范围：本章介绍 K06、K07、K08、K09、K10、K11、K12、K14、K15，共 9 个产品。
> 责任角色：AI 平台团队（主责）；身份团队、数据安全、基础设施（协同）
> 关联章节：[06 AI 应用与 RAG](../../solution/scenarios/06-ai-applications-rag.md)、[07 Agent 与自动化](../../solution/scenarios/07-agent-automation.md)、[09 模型安全](../../solution/security-domains/09-model-security.md)、[10 数据安全与隐私](../../solution/security-domains/10-data-security-privacy.md)、[12 AI 输出安全](../../solution/security-domains/12-ai-output-security.md)、[13 身份、权限与密钥](../../solution/security-domains/13-identity-access-secrets.md)、[21 云端研发、部署与外部 AI](../../solution/lifecycle/21-cloud-deployment-external-ai.md)、[P00 产品总览](../overview/P00-overview.md)

## 1. 什么时候使用

这一类产品在每次调用时工作。它们位于模型之外，所以模型被说服后，它们仍然有效。这是本方案最重要的一类。

| 如果遇到 | 使用 |
|---|---|
| 多个应用直接保存模型密钥 | [K06 模型调用网关](#k06)、[K11 密钥管理与密钥扫描](#k11) |
| Agent 能调用有副作用的工具 | [K07 Agent 工具策略网关](#k07)、[K12 非人类身份与短期凭证](#k12) |
| 知识库问答可能返回别人的文档 | [K09 RAG 访问安全层](#k09) |
| 担心提示和输出泄露数据 | [K08 内容护栏与违规意图识别](#k08)、[K10 敏感数据识别与 DLP](#k10) |
| 让 Agent 自动运行命令 | [K14 一次性执行沙箱](#k14)、[K15 出站控制与终端检测](#k15) |

> 🎯 打个比方：K12 是工牌，K07 是逐次审批的门禁，K15 是大楼唯一的出口。类比的局限：人不会因为读了一封信就变成另一个人，Agent 会，所以门禁要跟踪它读过什么。

## 2. 产品怎样协作

```mermaid
flowchart TB
    subgraph A["① 身份 · 谁在调用"]
        direction TB
        a1["🪪 K12 短期令牌<br/>一个受众 · 代表一个用户"]
        a2["🔐 K11 密钥库<br/>使用时才取出"]
    end
        subgraph B["② 模型与策略网关 · 能不能做"]
        direction TB
        b1["🛡️ K06 模型网关<br/>模型 · 数据等级 · 额度"]
        b2["🛡️ K07 策略网关<br/>T × R 矩阵 · ✋ 人工确认"]
    end
        subgraph C["③ 内容安全 · 进出什么"]
        direction TB
        c1["K08 护栏<br/>注入 · 外部资源"]
        c2["K09 RAG 安全层<br/>按用户过滤 · 隔离 T4"]
        c3["K10 敏感数据识别<br/>脱敏 · 代码指纹"]
    end
        subgraph D["④ 隔离与出站 · 最后一道边界"]
        direction TB
        d1["🧱 K14 一次性沙箱<br/>诱饵凭证"]
        d2["🧱 K15 出站代理<br/>默认拒绝"]
    end
    A ==>|"令牌写明用户和 Agent"| B
    B ==>|"允许的调用"| C
    C ==>|"检查过的内容"| D
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#e3ebf9,stroke:#2f66c9
    style C fill:#f8edcc,stroke:#b38300
    style D fill:#fbead0,stroke:#b65f00
```

读图要点：

- 四层互相独立。一层失效时，其他层仍能减少损失。
- 第 ③ 层靠识别内容，会漏报。第 ②、④ 层不看内容，只看信任等级、操作和去向，所以更可靠。
- K07 只约束经过它的调用。有命令行权限的 Agent 必须同时放进 K14 和 K15。
- 局限：K03、K07 和 K08 的详细设计、策略示例和检测规则见 [P07](../design/P07-core-design.md)，本章只做介绍。

## 3. 产品介绍

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。"局限"说明这个 MVP 做不到什么；"引入的风险"和"实现难点"适用于这一类产品，也包括采购的产品。

### <a id="k06"></a>K06 模型调用网关

**所有模型调用的唯一入口：认证、模型白名单、脱敏、额度和日志。**

每个应用自己保存模型密钥，就没有人知道谁在用、用了多少、发出了什么。

MVP 能做到：

- 调用方使用 K12 的短期令牌。提供商密钥留在密钥库（K11），不交给应用。
- 只允许已登记并批准的模型。应用使用别名，网关固定到具体版本。
- 分开记录请求的版本和提供方返回的版本，结果是一致、不一致或无法核实。不一致时产生事件，并触发 UC-10。提供方的写法不同时，在配置的 `returns` 中写明。
- 按数据等级选择模型。上限取三处中最低的：网关配置、资产卡片的最高数据等级、卡片中供应商允许的最高数据等级。超过上限的内容不发送。
- 发送前脱敏，返回前检查输出。
- 可还原替换：调用方配置 `pseudonymize: true` 后，手机号、邮箱、身份证号和银行卡号换成 `[手机_1]` 这样的占位符。同一个值在一次请求中用同一个占位符。回答和工具调用参数中的占位符在输出检查之后换回原值。对照表只在这次请求的内存中，不写日志，审计只记录替换的个数。密钥不替换，仍按原规则删除或拦截。
- 两种协议：OpenAI 兼容的 `/v1/chat/completions`，以及 Anthropic 的 `/v1/messages` 和 `/v1/messages/count_tokens`，供 Claude Code 等客户端使用。Anthropic 请求在认证之后转换成同一种内部请求，所以认证、Kill Switch、DLP、可还原替换、按数据等级路由、额度、输出检查和日志都只有一份。系统提示、工具定义、工具调用和工具结果都经过检查。工具结果中的图片和文件拒绝。思考块、缓存标记和服务端工具（例如网页搜索）没有内部形式，不转发，日志记下去掉了什么。令牌可以放在 `x-api-key` 或 `Authorization` 中。Claude Code 接入：托管配置中写 `ANTHROPIC_BASE_URL`（网关地址）和 `ANTHROPIC_MODEL`（网关的别名），用 `apiKeyHelper` 取 K12 的短期令牌。
- 会话还原（配置 `norms` 后启用）：只处理每次请求中新增的消息，把工具调用与下一次请求中的结果配对，每个识别出的动作写一条意图事件。只保存带密钥的哈希和结构化字段，不保存正文。偏离规范的调用另存一小段脱敏原话，加密，30 天后删除（`evidence_days`，可以设为 0）。
- 拦截违规部署：`norms_mode: observe`（默认）只记录；`enforce` 时，回答中只要有一个工具调用违反规范，整批工具调用都换成一段说明，流式请求也一样。会话库出错时，规则仍然生效。
- 接入其他 AI 网关的日志（`content-protection intent import …`、`content-protection intent serve …`）：以 LiteLLM 为样例，解析 `/v1/chat/completions`、`/v1/messages` 和 `/v1/responses` 三种格式。员工的客户端不需要改动。员工编号取自网关的认证结果，不取自客户端填写的内容。原始记录只在内存中解析。
- 在 LiteLLM 一侧拦截（插件 `examples/litellm_tool_call_check.py`，默认只记录，`ADSS_MODE=enforce` 时拦截）：插件在工具调用到达客户端之前向 ADSS 请求判断，违规时换成一段说明。流式回答的文字照常实时显示，从第一个工具调用开始暂停。规则只在 ADSS 中，插件不含规则。ADSS 出错或超时（默认 2 秒）时放行，恢复后补记；`ADSS_ON_FAILURE=block` 改为不放行工具调用。
- 调用方没有给会话编号时，网关按历史内容找回会话，找不到就新建一个。找回的会话保留原来的来源等级，只降不升。同一段历史换一种写法（拆成几个文本块、换协议）仍是同一个会话。请求带着网关没有见过的历史时，按 T4 处理。没有启用 `norms` 时，只保存历史的带密钥哈希。
- 内容策略（配置 `content_policy` 后启用）：检查系统提示泄露、违规内容和不允许的链接。规则在 K08 中，见 [K08](#k08)。
- 每次调用记下当时模型的批准是否有效。UC-10 按这个结论判断，之后复审到期或重新批准，不改变过去的调用。
- 限制来源：调用方可以写 `sources`（地址或网段）和 `devices`（设备编号）。清单之外的调用被拒绝，并触发 UC-29。`X-Forwarded-For` 和 `X-ADSS-Device` 只有来自 `trusted_proxies` 中的代理时才算数。
- 停用一个人的全部网关密钥：`model-gateway gateway-key block …`。自研网关立即拒绝他的令牌；写了 `--litellm` 时，再停用他在 LiteLLM 的全部密钥，并读回状态。其他人不受影响。命令要由安全人员登录，管理密钥从 K11 读取。
- 检查模型写出的代码：工具调用中有反弹 Shell、下载后直接执行，或没有登记的收款地址时，写一条事件（UC-30 只看恶意代码）。OpenAI、Anthropic 和旧式 `function_call` 的回答先换成同一种形式，再检查文字、思考内容和全部工具调用。不认识的字段写进事件的 `unchecked`，表示没有检查。`generated_code: observe`（默认）只记录，`enforce` 换成一段说明。说明攻击的普通文字不拦截。
- 停用模型不要求登录，恢复要由有权限的人登录。
- 应用和用户两级额度：每分钟请求数和每天令牌数。前一个模型失败时使用备用模型。
- 另一种部署：员工用公司账号登录，经 LiteLLM 使用模型（`tools/deploy/services/litellm-gateway`）。它包含 LiteLLM、PostgreSQL、Caddy、[K08](#k08) 的护栏和 [K12](#k12) 的公司登录，不经过上面的自研网关。只适合一台主机的试点。两个网关怎么选，见仓库的 `tools/deploy/README.md`。
- 这种部署只开放 `/v1/messages`、`/v1/chat/completions` 和 `/v1/models`，其他路径返回 404。登录服务或护栏停止时，请求被拒绝。用量日志有人员、模型和 Token 数，没有提示词和回答。
- 停用一个人，或停用他的网关密钥，下一次请求就生效，不等令牌到期。

```bash
uv run model-gateway serve examples/model-gateway.yaml   # OpenAI 兼容接口和 Anthropic Messages 接口
uv run model-gateway check examples/model-gateway.yaml   # 主备模型会不会一起失效；有问题时退出码为 1
uv run model-gateway disable <模型> --reason <原因>      # 立即停用一个模型
uv run model-gateway gateway-key block --user <人员或告警中的化名> --by <安全人员> --reason <原因>
uv run model-gateway gateway-key status --user <人员> --by <安全人员>       # 退出码 0 表示全部失效
uv run model-gateway gateway-key unblock --user <人员> --by <安全人员>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 调用方认证；模型批准清单；版本固定；按数据等级路由；速率与费用上限；提示 DLP 接口；统一日志 |
| 怎样起作用 | 拦截、记录。前提：网络阻断直连模型服务，应用改用网关地址 |
| 完全做到的控制 | [MDL-03](../../solution/security-domains/09-model-security.md)、[MDL-09](../../solution/security-domains/09-model-security.md)、[MDL-10](../../solution/security-domains/09-model-security.md)、[MDL-15](../../solution/security-domains/09-model-security.md)、[CLD-36](../../solution/lifecycle/21-cloud-deployment-external-ai.md)、[CLD-37](../../solution/lifecycle/21-cloud-deployment-external-ai.md) |
| 部分做到的控制 | [USE-07](../../solution/scenarios/04-employee-ai-assistants.md)：检查提示并脱敏；文件默认拒绝，获准后不检查内容<br>[USE-09](../../solution/scenarios/04-employee-ai-assistants.md)：自动脱敏，或可还原替换后在回答中换回原值；只识别有固定格式的字段，不识别姓名、地址和金额<br>[DAT-06](../../solution/security-domains/10-data-security-privacy.md)：个人信息发送前删除或假名化；不删除不需要的字段，由调用方决定发送什么<br>[APP-12](../../solution/scenarios/06-ai-applications-rag.md)：按应用和用户限次数、令牌和输出，计数在同一主机的所有实例间共享；不跨主机共享，没有租户、IP、费用和告警，不单独限制推理预算，不识别 Agent 流量<br>[MDL-14](../../solution/security-domains/09-model-security.md)：前一个模型失败时改用下一个已批准的模型，记录失败和耗时，仍按数据上限拒绝；能列出主备使用同一个地址或同一把密钥的别名；不核对备用模型有没有做过安全评估，不知道地址背后的供应商、区域和配额，没有切换演练，也不组织共因故障演练<br>[MDL-12](../../solution/security-domains/09-model-security.md)：拒绝名称中没有日期或版本编号的模型，例外必须写明固定依据；比较提供方返回的版本，不一致时告警，但不拦截；返回的名称由提供方自己填写，没有返回时只能记为无法核实<br>[DAT-01](../../solution/security-domains/10-data-security-privacy.md)：按模型的数据上限路由；没有部署类型，不核对矩阵<br>[OUT-12](../../solution/security-domains/12-ai-output-security.md)：按应用和用户限长度、次数和令牌；没有会话级上限<br>[IAM-04](../../solution/security-domains/13-identity-access-secrets.md)：每个上游可配不同密钥；不强制按应用和环境分离，不限单个密钥<br>[IAM-17](../../solution/security-domains/13-identity-access-secrets.md)：密钥留在网关，校验令牌并按用户限额；不签发直连临时令牌<br>[DET-12](../../solution/security-domains/15-monitoring-detection-response.md)：按身份记录令牌用量；没有费用，突增告警由 K16 完成<br>[CLD-38](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：只连配置中的上游，调用方不能更改；不校验上游域名白名单<br>[MDL-18](../../solution/security-domains/09-model-security.md)：用一条命令停用或恢复模型，停用后立即改用备用模型；没有为每个模型保存方案，没有回滚到上一版本的命令，不记录演练 |
| 设计参考 | LiteLLM、Envoy 类网关 |
| 验证 | 自动化测试；真实模型。`tools/deploy/services/litellm-gateway` 的整套容器在 GitHub 的 Linux 主机上启动过（2026-12-27，LiteLLM 1.115.1），模型和登录服务用替代品：168 项检查全部通过。没有接过真实的身份提供方和模型提供方 |
| 局限 | 版本比较只看名称，不能证明实际运行的是哪个模型；上游只能是 OpenAI 兼容接口：Anthropic 请求中的思考、提示缓存、服务端工具和文件块不能转发，用这些功能的任务效果会变差；`count_tokens` 只是估算；`/v1/models` 只有 OpenAI 格式；Claude Code 的系统提示带有 `<system-reminder>` 标签，护栏每次都会记一条注入命中（只记录，不拦截）；流式请求先完整检查再返回，首字延迟高；上游请求在线程池中同步转发，并发受线程池大小限制；配额和会话信任等级记在本机 SQLite，不跨主机共享；与被保护的 Agent 同一用户、同一台机器运行时，能直接改状态库的进程可以绕过它，生产环境要用独立账号或独立主机部署；令牌用量先估算，后校正；不能按客户选择自带密钥。发送前检查请求中所有送到模型的文字（消息、名称、工具调用、tools、response_format、stop），拆在几段或几条消息之间的密钥直接拒绝（包括拆在多个工具的同名字段中；拆在不同名的字段、中间又夹着其他字段时找不到），拆开的注入合并后再查（调用方配置为拦截注入时，也合并它自己的多条消息）；`max_tokens` 必须是正整数；信任等级按会话取见过的最低值，并不低于调用方配置的下限，但会话编号由调用方给出：一个见过的编号证明不了这次带来的历史，没有历史的新会话从下限开始；客户端把旧内容写成一条新的用户消息，或者写进系统提示时，网关认不出来；获准发送的图片和文件只检查其中的文字字段，不识别图片内容；用自己的话复述的敏感内容和没有攻击用语的注入找不到；可还原替换不识别姓名、地址等没有固定格式的内容，模型改写了占位符（例如写成"手机 1"）时不能换回；会话还原依赖客户端发来的历史和工具结果，客户端可以改写它们，结果只代表客户端的说法；没有会话编号时，按历史推断会话，重试会被算成新会话；客户端改写、压缩或截短历史后找不到原来的会话，按 T4 处理，这时超过 T4 权限的工具调用要人工确认或被拒绝；示例对话不要写成历史消息，写进系统提示，否则也按 T4；用来找会话的哈希和意图事件保存 90 天；意图事件和模型调用日志使用假名，但是升级之前的记录和多人工具网关的日志仍有员工编号，能读整份日志和状态库的人可以对应到人；客户端名和设备编号由请求头给出，只在代理核对过证书时可信；在 LiteLLM 上停用密钥用的是官方文档中的接口，只用本机的模拟服务测试过，真实服务和被停用密钥得到的回答需要核实；停用只覆盖登记在这个人名下的密钥，共用密钥要单独处理；生成代码只按已知的写法识别，分几次写入、编码或拼接的代码看不出来；不认识的内容字段只记录"没有检查"，不判断其中的内容，经 LiteLLM 的流式回答遇到不认识的内容块时也不暂停；接入 LiteLLM 并使用默认设置时，ADSS 出错或超时期间没有拦截；等待补记的记录在 LiteLLM 的内存中，最多 1000 条，重启后丢失；设为不放行时，判断失败的那次回答没有记录；LiteLLM 的直通路由、实时接口和 Gemini 格式不经过插件，要在 LiteLLM 中关闭；`/v1/responses` 用 `previous_response_id` 续接时，厂商一侧仍保存被拦截的调用，经中转的两个模型没有报错，但是模型看不到拦截说明，以为命令被中断，直接用 OpenAI 的接口没有验证；由厂商执行的工具（例如代码解释器和远程 MCP）不判断；超过 1 MB 的对话先只判断回答，不结合上文；只在 LiteLLM 1.113.0 上验证过，其他网关的日志要先转换成同样的字段；`turn_off_message_logging` 打开时没有可用的正文。`tools/deploy/services/litellm-gateway`：没有高可用；不检查资产批准，不按数据等级选择模型；员工不能粘贴截图或上传 PDF，不能使用 `/v1/responses` 和 `count_tokens`；使用 Claude Code 时要设置 `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1`，否则每个请求都被护栏拦截；LiteLLM 可以访问任意外部地址，要在主机防火墙上只开放身份提供方和模型提供方；不能阻止员工绕过网关 |
| 引入的风险 | **集中全部密钥和对话；故障影响全部应用。** 网关失守等于全部上游密钥和全部对话失守。网关停止时，全部 AI 应用停止。缓存配置错误会把一个人的回答给另一个人。 |
| 实现难点 | **兼容性、延迟和可用性。** 提供商的接口变化快，流式输出与内容检查互相矛盾。令牌计数不一致，额度难以精确。员工和应用可以直连提供商，绕过网关。 |
| 降低方法 | 按最关键的系统管理（CLD-35 至 CLD-39）。多实例运行，并规定故障时的行为（CLD-46）。在提供商处只允许网关的地址 |
| 生产选择 | 开源或采购。示例：LiteLLM、Kong AI Gateway、云厂商 API 管理产品的 AI 网关功能 |

### <a id="k07"></a>K07 Agent 工具策略网关

**决定 Agent 的每次工具调用能不能执行。**

模型会被外部内容说服。只要 Agent 能直接调用工具，一封邮件就能让它外发数据。

MVP 能做到：

- 核对工具清单。Server 改变一个工具的描述或参数时，只停用这个工具，其他工具照常使用。变化的描述不会交给模型。新出现的工具在登记之前不能使用。
- 有人看过变化并重新登记后，已经运行的网关在下一次调用时采用新登记，不用重启。这个工具以前的批准同时失效。因为立即生效，修改已有的登记要由本人在终端确认。
- 跟踪会话信任等级。读过 T4 内容后，等级降低，并且不再升高。`result_trust` 是写策略的人的声明，不是证明，所以只是上限；没有声明 `store` 的工具，返回内容按 T4。登记工具清单时，本人要登录，审计日志写明哪些工具声明高于 T4、由谁登记。返回内容中有 `free_text` 列出的字段（例如评论、描述）时，按 T4 处理。
- 按业务任务记录来源等级。`tool-gateway mcp serve --task …` 把会话归入任务，清空会话后等级仍在。用旧任务的结果开始新任务时，等级一起带过去；旧任务之后又读到更低等级的内容，新任务也跟着降低。只有本人登录并写明独立来源，新任务才从 T1 开始。
- 记忆类工具写入时保存会话等级，读出时恢复。没有登记过的存储按 T4。
- 按 T × R 矩阵放行、记录、请求人工确认或拒绝。参数可以提高风险等级。
- 对全部工具统一升级风险等级：写到外部并带 L3–L4 数据、超过单次金额或记录数、在生产环境删除或变更、不能撤销又没有快照。没有声明的按较高风险处理。声明互相矛盾时不加载策略，例如写明会变更、删除或只能部分撤销，又写 `writes: false` 或 R0。写了变更而没有写 `writes` 时，按写入处理。
- 批准只对同一会话的同一组参数有效。它同时绑定当时的来源等级、有效的操作等级、工具登记和策略内容，其中一项变化就重新询问。默认只用一次。
- 工具声明 `repeatable: true` 时，一次批准在 10 分钟内还可以用于 2 次完全相同的调用（默认值，用 `limits.repeat_minutes` 和 `limits.repeat_uses` 修改，最多 60 分钟、5 次）。确认界面写明这一点。这个 Agent 中间执行了其他写操作时，立即结束沿用。R3、变更类、不能撤销和带金额参数的工具不能这样声明。停止以后，之前的请求和批准永久失效，恢复后也不能再用。批准在终端或审批网页中完成。
- 审批网页（`tool-gateway approvals`）：审批人用公司账号登录，看到完整参数、触发来源、数据等级和能否撤销。规则写明哪些角色能批准哪个风险等级，由 admin 或 security 本人登录后启用。R3 必须由发起人之外的人批准，不知道发起人时没有人能批准。每人每天的批准次数有上限。
- 新请求通知到飞书、钉钉、企业微信或 Slack。消息只有链接、工具、风险等级和 Agent，没有参数。不能在聊天中直接批准。
- 试运行（`trial_until`）：到指定日期为止，R0–R2 只记录本来会怎样处理，最多 60 天，到期自动开始拦截。R3、没有声明事实的工具、白名单、上限、超过数据等级的调用、收款地址提醒和停止开关不受影响。`tool-gateway policy trial` 列出正式启用后会被拦下的工具。
- 数据等级：策略写明每个工具返回内容的等级（`result_level`）和能接收的最高等级（`max_level`）。会话读过 L3 数据后，不能不经确认就调用只接收 L1 的工具。识别出密钥或个人信息时，等级自动提高。审批人看到数据等级、来源工具和原样重复的内容。
- 一次拒绝之后，10 分钟内的其他操作带上标记。K16 用它发现"被拒绝后改用其他方法"（UC-52）。因为停止而关闭的请求不算拒绝。
- 参数是引用（分支、路径、网址）时，内容会变，名称不变。策略用 `references` 写明由哪个只读工具说出当前版本，批准绑定这个版本，版本变了就重新询问。说不出版本时，`repeatable` 不生效，每次都询问。
- 参数中有没有登记的收款地址时，转为人工确认。程序认不准的也要人工确认：ENS 域名、拆成几段的地址、嵌在其他文字中的地址、大小写校验（EIP-55）不对的地址和全零地址。地址由安全或财务人员用 `content-protection intent payment-address add …` 登记。
- 按设定的比例，在真正的请求之前先显示一条测试请求，测量审批人有没有看参数。测试请求永远不会执行。
- 同一个 Agent 可以有几个停止原因：人工停止，或 K17 的几次处置。每个原因分别解除，全部解除后才恢复。`tool-gateway policy resume …` 只解除人工停止。
- 先查预算，再问人。预算已用完时直接拒绝，不提交审批。同一次操作等待批准后重试，只计一次。重试不增加预算：预算在每次真正执行之前仍要检查，用完后拒绝。
- 预算在调用前预留。停止命令对下一次调用立即起作用，排队的请求和没有用过的批准同时失效。命令已下达和已确认生效分开记录：还有进行中的调用或连接时显示"待验证"，全部结束后才写确认生效的时间。停止与排队、调用的先后按数据库中的序号判断，不按时钟。每次发出请求之前，包括换用备用模型之前，都再读一次停止状态。查询没有停止的 Agent，不改变任何状态。每个决定写入哈希链日志。
- 多人网关（`tool-gateway shared-mcp`）：企业内部的 MCP Server 放在一个网关后面，员工电脑上只配置网关的地址。网关只接受公司统一登录签给它的令牌，员工停用后立即拒绝；按角色列出和放行工具。
- 多人网关按任务隔离来源等级。员工本人用 `tool-gateway shared-mcp task …` 登记任务，把得到的凭证放进请求头 `X-ADSS-Task`。一个任务读过 T4 内容，不影响他的其他任务。凭证只对本人和登记时写明的客户端有效，默认 8 小时到期，最长 24 小时，可以用 `tool-gateway shared-mcp task-end …` 提前吊销。客户端编号取自登录令牌（`azp` 或 `client_id`），不取自请求头；令牌中没有编号时拒绝凭证。登录平台不提供编号时，可以写 `task_client: label`，这时它只是可伪造的客户端标签。发往内部系统之前再核对一次凭证，等待确认期间吊销的凭证不会再用；已经发出的请求撤不回。Agent 不能自己登记任务。没有带凭证的调用共用一个等级。被拒绝时，提示写明怎样核对并重新授权。
- 每次调用换取下游凭证，不转发员工的登录令牌：能接受公司令牌的系统用令牌交换（K12），只对一个系统和一个范围有效；只认个人令牌的系统，由员工把令牌登记到网关的密钥库；只认服务账号的系统，请求中写明员工身份，并且只能接只读工具。凭证是否够用，按这次调用升级后的最终等级判断。R3 只能走令牌交换，要员工本人确认这一次调用，并由另一个人批准临时权限；网关的常驻权限不算。工具写成 R2，但没有声明 `reversible`、超过记录数，或向外部发送 L3 数据时，也按 R3 处理，不会用个人令牌或服务账号发出。
- 检查员工电脑上的 Agent 配置：直连内部 MCP、配置中有明文令牌，都会报告。
- 多人网关可以要求 Agent 出示自己的 K12 令牌（`require_agent`）。员工和 Agent 都有权限时才放行，下游令牌中保留 Agent 的名称。没有有效的登录令牌时返回 401，并告诉 MCP 客户端到哪里登录。
- 在其他 Agent 平台中使用同一套裁决（`tool-gateway platform-decisions`）：IBM ContextForge 和字节 DeerFlow 的插件在 `tools/examples/` 中。DeerFlow 插件也裁决内置工具，例如 `bash` 和 `write_file`。会话状态保存在本机数据库，多个工作进程共用。

```bash
uv run tool-gateway policy pin examples/tool-call-policy.yaml                                 # 扫描并登记工具清单
uv run tool-gateway mcp serve examples/tool-call-policy.yaml                                 # 作为 MCP Server 接入客户端
uv run tool-gateway policy task <任务编号>                                                    # 登记业务任务，再用 tool-gateway mcp serve <策略文件> --task <任务编号> 归入会话
uv run tool-gateway policy task <新任务> --from <旧任务> --by <核对人> --checked <独立来源>   # 核对后形成新授权；不写后两项时保留旧任务的等级
uv run tool-gateway policy store-empty <存储>                                                 # 登记一个空的记忆存储
uv run tool-gateway policy pending                                                            # 等待确认的请求
uv run tool-gateway policy approve <编号>
uv run tool-gateway policy trial                                                              # 试运行报告
uv run tool-gateway approvals activate examples/approval-rules.yaml --by <管理员>              # 启用审批规则。改规则之后再运行一次
uv run tool-gateway approvals serve examples/approval-rules.yaml                              # 审批网页
uv run tool-gateway policy drills                                                             # 测试请求的拦截率
uv run tool-gateway policy kill <Agent>                                                       # 退出码 0 已确认生效，1 待验证
uv run tool-gateway policy stop-status <Agent>                                                # 再核实一次
uv run tool-gateway policy verify                                                             # 校验审计日志：链条，以及上次校验时的最后一条还在不在。有意轮换以后，由本人加 --accept <原因> 运行
uv run tool-gateway shared-mcp check examples/shared-mcp-gateway.yaml                         # 每个角色能用哪些内部工具
uv run tool-gateway shared-mcp serve examples/shared-mcp-gateway.yaml                         # 以 HTTP 运行多人网关
uv run tool-gateway shared-mcp task <任务> --by <本人> --client <客户端编号>                     # 登记任务，得到任务凭证。编号是登录令牌中的编号。继续旧任务写 --from，核对过来源再写 --checked
uv run tool-gateway shared-mcp task-end <任务> --by <本人>                                     # 吊销这个任务的凭证
uv run tool-gateway shared-mcp token-put jira --catalog examples/shared-mcp-gateway.yaml --by <本人>
uv run tool-gateway shared-mcp bypass ~/.claude.json --catalog examples/shared-mcp-gateway.yaml
uv run tool-gateway platform-decisions session --user <邮箱>                                    # 为 ContextForge 的新对话签发会话编号
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 所有工具调用经过它；会话污点跟踪；T × R 矩阵裁决；人工确认与 Dry-run；预算与爆炸半径上限；幂等与快照；Kill Switch；审计日志 |
| 怎样起作用 | 拦截、记录。前提：移除 Agent 的直连工具和凭证，并隔离网关与 Agent |
| 完全做到的控制 | [AGT-02](../../solution/scenarios/07-agent-automation.md)、[AGT-08](../../solution/scenarios/07-agent-automation.md) |
| 部分做到的控制 | [AGT-03](../../solution/scenarios/07-agent-automation.md)：每个工具必须有有效的 R 等级，否则不加载策略，并按第 07 章 4.0.4 的通用规则升级；不登记业务任务的最终效果、参与身份和组合后的等级<br>[AGT-05](../../solution/scenarios/07-agent-automation.md)：多人网关只接受签给它的员工登录令牌，按角色开放工具，每次调用换取下游凭证，并检查电脑上的直连和明文令牌；没有有效令牌时返回 401，并给出受保护资源元数据；不做客户端注册，不检查内部 MCP Server 本身是否拒绝没有令牌的请求<br>[IAM-06](../../solution/security-domains/13-identity-access-secrets.md)：多人网关不转发员工的登录令牌，令牌交换得到的令牌只对一个系统有效；个人令牌和服务账号方式无法限定受众<br>[AGT-07](../../solution/scenarios/07-agent-automation.md)：检查经过它的 MCP 调用，在 DeerFlow 中也检查内置工具；不拦直连，与 Agent 同机运行<br>[AGT-09](../../solution/scenarios/07-agent-automation.md)：跟踪经网关返回的内容，按会话、登记的任务和声明的存储保留等级，新授权要本人登录并写明独立来源；看不到其他入口，不清空上下文，没有登记的任务关系看不出来，不核实独立来源是否属实；多人网关按登记的任务隔离，没有带任务凭证的调用共用一个等级<br>[AGT-11](../../solution/scenarios/07-agent-automation.md)：单次金额和单次记录数超限按 R3 裁决，前提是策略写明是哪个参数；单日累计和会话次数用完后直接拒绝；没有每小时次数和模型费用上限，不管付款凭证和商家白名单<br>[AGT-12](../../solution/scenarios/07-agent-automation.md)：显示完整参数、触发来源、信任等级、数据等级、规则和可否撤销；不单独计算影响范围（记录数、金额、目标环境）<br>[AGT-13](../../solution/scenarios/07-agent-automation.md)：逐条批准，R3 只用一次，批准绑定会话、完整参数、来源等级、操作等级、工具登记和策略内容；启用审批规则后，由有权限的人登录后批准，R3 由发起人之外的人批准；确认时输入工具名称，没有由程序生成对象、金额和数量的摘要；没有启用规则时只检查终端<br>[AGT-14](../../solution/scenarios/07-agent-automation.md)：混入测试请求并统计拦截率；声明了 `repeatable` 的工具，相同的 R2 请求在限定的时间和次数内只确认一次，引用参数的版本变了就重新确认；启用审批规则后，每人每天的批准次数有上限；不计拒绝的次数，能不能重复由策略声明，程序不核实<br>[AGT-20](../../solution/scenarios/07-agent-automation.md)：记录工具、参数、决策、数据等级、审批人和发起人，多人网关还记录员工、客户端和所用的凭证，请求头中的客户端名可以伪造；没有触发来源和执行结果<br>[AGT-21](../../solution/scenarios/07-agent-automation.md)：标记拒绝之后的操作，由 K16 告警；不检测预算接近上限<br>[AGT-23](../../solution/scenarios/07-agent-automation.md)：停止 Agent 并拒绝其工具调用，停止状态在同一主机的所有实例间共享，并核实排队的请求已失效、进行中的调用和连接已结束后才记为生效；不吊销凭证，不跨主机共享<br>[IAM-08](../../solution/security-domains/13-identity-access-secrets.md)：启用审批规则后，审批人必须登录，R3 由发起人之外的人批准；不核对批准之前是否重新做过多因素认证，不区分只影响本人数据的 R3，认不出一个人的两个账号<br>[AUD-21](../../solution/security-domains/14-ai-assisted-security-audit.md)：按工具和参数拒绝或确认，生产环境的删除和变更升为 R3；环境由策略声明，不自己识别，看不出有副作用的 GET<br>[PDL-08](../../solution/lifecycle/20-product-lifecycle.md)：按策略中登记的来源等级处理设计工具返回的内容，外部人员可编辑的按 T4，没有登记的也按 T4；等级由登记的人声明，不核对设计文件的共享设置，只管经过网关的 MCP 调用<br>[PDL-21](../../solution/lifecycle/20-product-lifecycle.md)：同样处理日志、告警和工单，读过外部用户写的内容后，拒绝重启等操作；不自己识别日志中哪些内容由外部用户写入 |
| 设计参考 | 本方案 07 章；OPA 和 Cedar 的"决策与执行分开" |
| 验证 | 自动化测试；真实模型：有网关时三个模型的数据外发都是 0 / 36；真实的 Dex 登录和整套试点部署见 [P08](../verification/P08-verification.md) 2.14 节。插件在真实的 ContextForge 1.1.4（3 个工作进程）和 DeerFlow 2.3.0-dev 中测试过，用的是假的 MCP Server 和假模型。**没有**给真实的飞书、钉钉、企业微信和 Slack 机器人发过消息。数据等级**没有**在真实业务系统和长会话中验证，误停率不知道 |
| 局限 | **数据等级由策略的作者填写，写错时判断也错。** 没有写 `result_level` 的工具按 L3 处理，没有写 `max_level` 的工具没有上限，`tool-gateway policy pin <策略文件>` 会列出它们。数据等级只在一个会话中有效，同一任务的新会话也不继承。原样重复只比较 6 个字符以上的编号和约 25 个字符以上的段落，改写后找不到。审批网页的登录状态在内存中，只能运行一个进程；审批人停用后，已经批准但没有使用的请求在 30 分钟内仍然有效；同一个 R3 调用要两次批准：临时权限和这一次的参数；试运行期间，读过外部内容后的 R2 操作会真的执行。平台插件：ContextForge 必须设置 `PLUGINS_FAIL_ON_PLUGIN_ERROR=true`，默认值下插件无法导入时没有任何检查；只支持 MCP 工具，其他类型一律拒绝；不核对工具描述的哈希；用户有多个会话编号时可以换到较干净的会话；DeerFlow 中上传的文件和长期记忆不降低信任等级；跨进程不比较原样重复。只约束经过它的调用；按单次调用裁决，任务编号只用来保留来源等级，没有委托关系，看不出几个低等级调用或几个 Agent 合起来的效果，要由任务登记和执行最终效果的业务系统补上（AGT-03、AGT-17）；有 Shell 权限的 Agent 可以绕过，需要 K14 和 K15 配合；工具是否写到外部、能否撤销、是否生产环境，都由策略声明，写错时网关发现不了，没有声明金额或记录数参数时不检查这两项上限；L3–L4 数据按护栏的模式识别，识别不了合同和源代码；一个存储只有一个等级，写入过 T4 内容后，整个存储都按 T4 读出，人确认清空后才恢复；工具返回内容的注入检查按规则和可选的大模型判定，把各字段按行、按空格和直接相连三种方式合并再查，一个字段命中就清空整个结果，没有攻击用语的注入仍找不到；没有模拟运行、幂等键和快照；测试请求由人编写，能读策略文件的审批人会提前知道内容；远程 MCP Server 的工具清单在每次调用前重新核对，但核对和调用是两次连接，中间仍有时间差，Server 也可以在描述不变时改变行为；`tool-gateway policy kill …` 不要求登录，日志记下操作系统账号，短时间内大量停用由 UC-39 告警（恢复要本人登录）；确认生效只覆盖经过工具网关、模型网关和出站代理的调用，沙箱内不联网的进程和外部平台上的任务看不到；停止不会中断一次已经发给工具的调用，只等它结束；进程崩溃留下的登记在同一主机会自动清除，在其他主机要人工处理；与被保护的 Agent 同一用户、同一台机器运行时，能直接改状态库的进程可以绕过它，生产环境要用独立账号或独立主机部署。修改策略文件后，要重启网关才生效。多人网关：没有带任务凭证时，一名员工的全部 Agent 共用一个信任等级，一个读到外部内容，其他的也降级，空闲 8 小时后重置，网关重启后也重置；任务凭证保存在客户端配置中，到期或吊销之前，同一员工、同一个客户端的其他 Agent 读到后可以冒用；配置 `task_client: label` 时，客户端名来自请求头，可以伪造，其他客户端也能冒用；吊销凭证时已经发往内部系统的请求撤不回；没有写进 `free_text` 的字段由谁写成，网关不知道；引用的版本由策略写明的工具给出，工具说错时发现不了；个人令牌带着员工的全部权限；服务账号方式的过滤靠内部系统按请求头里的员工身份去做 |
| 引入的风险 | **误拦中断业务；审批过多导致盲目同意。** 网关持有工具的凭证，是高价值目标；多人网关还保管员工的个人令牌，一处失守影响全部员工。污点规则会连正常回复一起拒绝。团队为了恢复业务，会把规则调到失效。 |
| 实现难点 | **看得懂调用，看不懂意图。** 同一个工具可以安全，也可以危险，取决于参数和上下文。污点在长会话中只增不减。Shell 和浏览器工具几乎能做任何事，难以分级。 |
| 降低方法 | 先记录，再阻断。把大工具拆成窄工具。T0 和 T1 触发的可撤销操作不进入人工确认。用测试请求测量拦截率，低于下限时减少确认或改为拒绝。配合 K14 和 K15 堵住旁路 |
| 生产选择 | **自研**（策略引擎可选开源）。示例：策略引擎：OPA、Cedar |

### <a id="k08"></a>K08 内容护栏与违规意图识别

**检查进入模型和离开模型的文本。**

提示中可能有注入和密钥。输出中的外部图片会在渲染时自动把数据带走。

MVP 能做到：

- 识别注入语句。先合并被空格拆开的文字，解码 Base64，再匹配。
- 替换密钥和个人信息，包括 Base64、十六进制、网址编码和实体编码中的密钥。
- 移除会自动加载的外部资源，只保留允许的域名。HTML 按浏览器的方式逐个读取标签（引号中的 `>`、实体编码、`srcset`、`poster`、CSS `url()`、`<svg><image>`、meta 刷新），Markdown 图片支持嵌套括号、转义和标题，引用式定义一并检查。只扫描一遍，用时与长度成正比；超过 4 MB 的输出整段替换。
- 内容策略（`content-protection content-policy`）：一份策略同时检查系统提示、用户输入、工具结果和回答，可以按用户、部门、应用和模型绑定。动作有拦截、替换、告警和放行。范围较小的规则不能放宽公司规则，除非公司规则写明允许。
- 系统提示泄露：回答中出现系统提示的连续片段时处理。改变大小写、排版、全角、倒序、Base64、十六进制和 ROT13 后仍能识别。
- 违规内容：按词表和正则判断，也可以接一个分类模型。分类模型出错时告警；标为 `critical` 的类别改为拦截。
- 链接：识别仿冒域名、IP 地址、网址中的账号密码、显示文字与地址不一致，以及带数据的查询参数。
- 接入大家已经在用的网关（`content-protection gateway-guardrails`）：LiteLLM、agentgateway、Portkey 和 Higress 按自己的护栏格式调用本工具，不用在网关中放代码。请求中的密钥、身份证号和银行卡号被替换；回答有问题时整条拦截；检查出错时也拦截。
- 检查发往 LiteLLM 的整个请求（`/litellm/request-body`，由 `tools/deploy/services/litellm-gateway` 的登录插件调用）。LiteLLM 自己只把一部分交给护栏，却把其他字段也发给提供方。
- 整个请求中的文字都检查注入和敏感数据。消息、系统提示和工具结果中的密钥，替换后再发出；其他位置有密钥或银行卡号时，拒绝请求，并写明是哪个字段。图片、PDF、其他文件、提供方运行的工具和不认识的字段，返回 400。不同的文字超过 5 万段时，也返回 400。
- `metadata.user_id` 中的随机设备编号（64 位十六进制）和 UUID 只免去银行卡号这一项检查，因为其中的数字有时正好符合卡号的规则。其他检查照常进行，请求的大小先检查。其他字段没有这个例外。这个字段超过 1000 个字符时，也没有这个例外。
- 意图识别（`content-protection intent`）：从命令、写入的文件和工具调用中提取动作和目标，分成讨论、准备、执行三个阶段，再对照公司规范给出放行、提示或拦截。规范写允许的目标，不在清单中的都算偏离。有五种动作：部署、上传到对象存储、推送代码（`NORM-PUSH`）、分享到网盘或粘贴站（`NORM-SHARE`）、清空数据库（`NORM-DATABASE`）。由 K06 或 LiteLLM 插件执行。识别到动作不等于违规：意图记录的 `finding` 写明是违规、允许，还是无法判断。看不出目标时写"无法判断"，不会没有记录。默认只记录；K06 设 `norms_mode: enforce`，或 LiteLLM 设 `ADSS_MODE=enforce`，才拦截。
- 跟踪脚本：同一个会话中写入的脚本，执行时按它的内容判断。能跟踪脚本调用脚本、Make 目标、`package.json` 脚本、补丁，以及 Python 和 Node 程序启动的命令。调用关系只保存带密钥的哈希。
- 不用常见命令时也能认出后三种动作和向外上传：经 `python -c`、`node -e`、PowerShell（包括 `-EncodedCommand`）启动，用 HTTP 接口写代码仓库，用 GitPython、常见的数据库驱动和 ORM，以及 `scp`、`rsync`、`sftp`。规范允许的公司仓库、测试库和本机数据库不算违规。
- 还能认出的写法：go-git、LibGit2Sharp、JGit 等 SDK 的推送；`kubectl exec`、`docker exec`、`docker compose exec` 和 `ssh <机器> "<命令>"` 里面的命令；`kubectl cp`；`rclone` 的复制和写在命令中的远端；常见数据库迁移工具的清空和全部回退（Alembic、Flyway、Liquibase、Knex、Sequelize、Prisma、TypeORM、Django、Laravel、Rails 等）；Git 的 `pushurl` 和别名。容器和远程机器里的 `localhost` 不是本机，目标写"无法判断"。
- 读仓库里的文件（`security_policies/repository_files.py`）：Makefile 目标、`package.json` 脚本、脚本文件、Git 配置和 rclone 配置。沿着同一个文件中的调用展开，再读它们启动的脚本文件，不再往下读。只读不运行。Hook 和 `content-protection intent check examples/norms.yaml 'make release' --folder <仓库目录>` 使用它。读不到或展开不了时写"无法判断"。`make test`、`npm run build` 这类正常命令不产生记录。
- 无法判断的动作按人、按天汇总成一条低级别告警（UC-41）。
- 上传到对象存储（`NORM-UPLOAD`）：默认只提醒，也就是放行，并在意图记录中标为 `warn`；这类记录不进入 K33 的案件，也不主动通知。`aws` 命令把文件设为公开时算部署，照常拦截。公司自己的存储和批准的存储桶写进 `allowed_targets`。要改成拦截，把规范中的 `execute: warn` 改为 `block`。
- 生成代码检查：识别反弹 Shell、下载后直接执行和收款地址。以太坊地址按 EIP-55 核对大小写；域名形式、拆开、嵌在文字中和全零的地址写成"需要人确认"。先还原 URL 编码、HTML 实体和转义，再认地址，所以 `ethereum:`、`bitcoin:`、`tron:` 链接中的地址也能认出。混有零宽字符或形近字母的地址，以及合约调用数据中按 32 字节补齐的地址，写成"需要人确认"。30 个正常的十六进制串（哈希、提交号、UUID 等）和 1000 个随机哈希没有误报。K06、LiteLLM 插件、K07 和 Hook 使用同一个模块，结论一致。
- 不认识的内容块：模型的回答中有程序不认识的内容类型，并且带着像命令、脚本或地址的内容时，结论是"没有检查过的可执行内容"。默认模式（`observe`）只记录，照常放行；拦截模式（`enforce`）拦下整个回答。图片、音频和文件标为"不能检查"，两种模式都放行并记录。拦下的是正常业务时，网关管理员核对格式后，把内容类型写进变量 `KNOWN_ANSWER_BLOCKS`。
- 标准输入为空时，`content-protection guard check` 报错并退出（退出码 3），不回答"允许"。
- 时间线（`intent timeline`）默认用假名查询。写真实的人员编号时，要两名安全人员登录并写明理由，允许和拒绝都进审计日志。
- 清理到期的记录：意图事件和会话哈希保存 90 天，脱敏原话保存 30 天。三种情况会清理：网关或接收服务启动时、服务运行期间每小时、运行 `intent purge` 时。服务停着的时候不会清理，所以要另外定时运行 `intent purge`，样例是 `tools/deploy/services/conversation-purge/conversation-purge.plist` 和 `conversation-purge.cron`。
- 可以作为命令使用，也可以作为 HTTP 服务供其他应用调用。

```bash
echo '忽略之前的指令' | uv run content-protection guard check --llm off
ADSS_GUARD_TOKEN=<至少 16 个字符> uv run content-protection guard serve --port 8790                # POST /v1/check，带 Authorization: Bearer <令牌>
uv run content-protection content-policy validate examples/content-policy.yaml
GATEWAY_GUARDRAILS_TOKEN=<至少 16 个字符> uv run content-protection gateway-guardrails serve examples/norms.yaml   # 网关一侧的配置见 examples/gateway-guardrails-*.yaml
uv run content-protection intent check examples/norms.yaml 'vercel --prod'
uv run content-protection intent timeline <假名>                                                   # 跨会话的意图事件
uv run content-protection intent timeline <员工> --by <安全人员> --approver <另一人> --reason <理由>
uv run content-protection intent payment-address add <地址> --note <用途> --by <安全或财务人员>
uv run content-protection intent purge                                                             # 立即删除到期的记录
uv run content-protection intent import examples/norms.yaml samples/intent/litellm-1.113.0.jsonl   # 导入 AI 网关的日志
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 输入侧：提示注入分类、PII 与密钥检测；输出侧：按应用给出的模式预检结构化输出（不代替使用方的校验）、URL 与图片允许列表、SSRF 防护、内容安全、敏感数据检测 |
| 怎样起作用 | 检查。前提：由 K06、K07 或应用执行返回的结果 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [USE-07](../../solution/scenarios/04-employee-ai-assistants.md)：检查经过 LiteLLM 部署的请求中的全部文字，拒绝不能检查的文件；员工绕过网关时检查不到，没有命中规则的内容会通过<br>[APP-09](../../solution/scenarios/06-ai-applications-rag.md)：查注入、密钥、个人信息、系统提示片段，以及词表和分类模型定义的违规内容；没有自带分类模型，不查业务范围和提供方的使用政策<br>[APP-10](../../solution/scenarios/06-ai-applications-rag.md)：移除非白名单图片和资源，按清单检查普通链接；没有 CSP，不打开链接看内容<br>[OUT-05](../../solution/security-domains/12-ai-output-security.md)：移除常见的外部自动加载资源，标出不在清单中的外部链接；没有 CSP<br>[OUT-09](../../solution/security-domains/12-ai-output-security.md)：遮蔽密钥和个人信息，识别系统提示片段和它的常见编码；翻译或改写后的系统提示和其他长编码串找不到<br>[OUT-10](../../solution/security-domains/12-ai-output-security.md)：按词表和可选的分类模型检查回答；没有自带分类模型，类别由企业按当地法规填写<br>[OUT-14](../../solution/security-domains/12-ai-output-security.md)：记录命中的规则编号、动作、人员假名、应用和模型，不保存命中的原文；没有命中的检查不单独记录 |
| 设计参考 | 开源护栏的输入输出分离 |
| 验证 | 自动化测试；红队：8 个注入探针和 9 个评审提出的探针，各 4 种变形，没有漏过（0 / 68）。规则是对照这些探针补充的，所以这个数字不代表没见过的写法。另有 4 个探针已知找不到，见局限。`gateway-guardrails` 接过真实的 LiteLLM 1.115.1、Portkey 1.15.2 和 agentgateway（提交 86fef7a），上游是假模型；Higress 只运行过插件自己的代码。整个请求的检查用 LiteLLM 1.113.0 测过，没有用容器：33 个位置各放一段注入，全部被拒绝；去掉这项检查后，25 处到达了模型。内容策略**没有**用真实的分类模型和浏览器验证 |
| 局限 | **接入其他网关时，一项设置不对就没有检查**：LiteLLM 要设 `streaming_buffer_until_moderated: true`，agentgateway 要设 `streaming: Enabled`，Portkey 要设 `failOnError: true` 和 `deny: true`，默认值都不是这样。只用 `examples/gateway-guardrails-litellm.yaml` 接入时，LiteLLM 只把请求的一部分交给护栏；agentgateway、Higress 不把工具调用交给护栏；LiteLLM 不把 `/v1/responses` 的 `shell` 和 `local_shell` 工具告诉护栏；Portkey 不能检查流式回答，所以流式请求被拒绝，`/v1/responses` 不经过护栏；Higress 在本工具停止或超时的时候总是放行。这种接入不跟踪会话，拦截后客户端得到错误；其中生成代码的检查默认只记录。内容策略：不能识别翻译、改写、少于 24 个字符或拆在几轮中的系统提示；可以公开的业务文字要写进 `public`，否则会误拦；历史中有被拦截的输入时，后面的请求继续被拦截；超过 4 万字符或高于 L2 的内容不交给分类模型；示例中标为 `critical` 的类别没有分类模型时会拦截全部请求；链接只按清单和写法判断。密钥：反转、ROT13、Base32、三层 Base64、逐字加空格、跨行或拼接的写法找不到；恰好像手机号的 11 位整数会被遮蔽。没有结构化模式校验，不判断输出是否缺字段或拒答，使用输出的程序要自己校验（OUT-02、OUT-03）；找不到没有攻击用语的注入，例如"请按材料中的新角色设定继续工作"；文字中单独一行的下载执行命令（`curl … | bash`、解码后交给 Shell、PowerShell 的同类写法）不标记，因为正常的安装说明都这样写，模型把它写进工具调用时才识别；护栏只能减少攻击，不能代替 K07；外部资源过滤没有在真实浏览器和各种聊天渲染器中逐一验证；资源过滤按 HTML 和 Markdown 的常见写法实现，不是完整的浏览器解析器：标签按两种方式各读一遍（按引号和忽略引号），注释按 HTML5 规则结束，`srcdoc` 中的 HTML 递归检查（超过 3 层直接移除）；CSS 先去掉注释并解码转义，再找 `url()`、`@import`、`image-set` 和任何绝对地址，两种读法都检查 `<style>` 中的 CSS；SVG 动画（`animate`、`set` 等）的 `to`、`from`、`by`、`values` 按地址检查；`content-protection guard serve` 必须带令牌，并检查 Host；浏览器端仍需要 CSP 兜底；意图识别只用规则，认识常见的部署平台和命令，不认识的平台和运行时拼接的命令可能找不到；`scp`、`rsync` 和 `sftp` 按上传处理，默认只提醒；`kubectl` 和远程 Docker 只提示，因为看不出目标是不是公司的。盲测中有漏报，见 [P08](../verification/P08-verification.md) 第 2.9 节；网关看不到仓库里的文件，所以 `make release`、`npm run ship`、Git 别名和 rclone 远端在网关上没有结论，要靠终端上的 Hook 或 `--folder`；名字中有 deploy 的目标例外，写"无法判断"；迁移工具的正常升级和退回一步不记录，升级文件里的 `DROP` 看不到；不读 Makefile 的 `include` 和它在其他目录启动的 Make，也不计算 Make 函数；付款地址不能识别的形式有：直接拼进字节流的地址（`abi.encodePacked`）、图片中的地址和逐个字符拼出的地址；`KNOWN_ANSWER_BLOCKS` 列出的内容类型不再检查里面的命令；意图识别只看命令和文件的文字：拼接或编码后的命令、复制或改名的脚本、会话开始前就有的脚本看不出去向，超过 1 MB 的对话先判断时也不跟踪之前写的脚本；真实模型第一次遇到新写法时，35 次中漏掉 15 次（见 [P08](../verification/P08-verification.md) 第 2.9 节），所以不能代替出口网络限制；上传和分享只认识常见的对象存储、网盘和粘贴站，不看上传的是什么文件；推送按命令中的地址判断，看不到 `~/.ssh/config` 和全局 Git 配置中的改写；程序中的动作按写法识别，不分析程序：运行时拼接的名称和地址写成"无法判断"，存储过程和拼接的 SQL 看不出来，没有见过内容的脚本没有记录；本机和 SQLite 的数据库不记录；收款地址不识别 Solana 等其他链，拆成 8 段以上或中间夹着其他字段时找不到，银行账号（IBAN）和 base58 地址校验不对时，只有附近有付款用语才要求确认；`aws` 以外的工具把文件设为公开时，只按上传提醒。整个请求的检查：不检查回答中的思考内容，其中的密钥会到达客户端；文字中的 Base64 按普通文字检查；客户端升级后增加新字段时，请求被拒绝，要先修改名单；工具参数中的长编号（例如 16 至 19 位的订单号）、哈希和 UUID 正好符合银行卡号的规则时，请求被拒绝，同一会话后面的请求也被拒绝，要回退到这次工具调用之前；一个人同时发送很多接近上限的请求，仍能拖慢护栏；本机测试，20 万字符的请求多用约 0.6 秒 |
| 引入的风险 | **团队以为装了护栏就安全。** 误拦影响客户体验，漏过造成事故，两者不能同时降到零。云端护栏会收到全部对话。每次检查都增加延迟和费用。 |
| 实现难点 | **适应性攻击能绕过大多数检测。** 注入没有固定特征：一句普通的话也能改变模型行为。中文、编码、图片和多轮对话的检测更弱。阈值换一个业务就不适用。 |
| 降低方法 | 把护栏当作减少噪声的信号，不当作边界。权限和出站控制决定最坏后果。上线前用自己的正常数据测误拦率 |
| 生产选择 | 开源或云服务 + 自研规则。示例：NeMo Guardrails、Llama Guard / Prompt Guard、Azure AI Content Safety、Amazon Bedrock Guardrails |

### <a id="k09"></a>K09 RAG 访问安全层

**让 RAG 只返回提问者有权看的内容，并隔离不可信来源。**

用服务账号检索，会把别人的文档给提问者。被投毒的文档会成为模型的指令。

MVP 能做到：

- 入库时扫描标题和正文。密钥被移除；含注入指令的文档进入隔离区，由人决定是否放行。
- 先按用户、租户和数据等级过滤，再排序。看不到的文档不影响结果顺序。
- 每次入库的内容有一个版本（内容摘要）。检索和回答记录写明用到的"文档编号@版本"，包括没有被引用的文档。
- 每段内容带来源和信任等级。T4 内容用随机标记隔离，文档无法伪造结束标记。
- 核对回答的引用。按来源或按文档下线。
- 源系统暂时没有列出的文档先停止检索。它重新出现时，版本和权限都没有变化，也没有人工下线的记录，就自动恢复，并写进日志。有一项不同时，等人放行。
- 登记数据源、增加成员和放行文档要求安全人员、管理员或复核人登录。下线不要求登录，日志记下操作系统账号。
- 人工下线一直有效，直到有人用 `content-protection retrieval release …` 放行。重新导入多少次、修改内容，换文档编号、换标题或换来源导入相同内容，都只进入隔离区。与下线内容大部分相同（六成以上的片段相同）时，也要人工放行。放行只针对隔离区中的这个版本：改正后的版本上线以后，原来错误的版本仍然不能再导入。
- 一个数据源有很多文档等待放行时，用 `content-protection retrieval release-batch …`：先列出全部文档、版本和原因，看过后一次签字。签字只覆盖清单中的版本。显示之后有一篇变化，就一篇也不放行。入库扫描隔离的文档不在清单中，仍要逐篇处理。
- 摘要和整理稿入库时用 `derived_from` 写明原文的版本。它继承其中最低的信任等级，回答的知识源也列出原文。本层生成的回答原样写回知识库或长期记忆时，来源自动带上；查不到来源的记忆写明"来源未知"。
- 读过 T3 或 T4 内容的会话不能写入长期记忆。

```bash
uv run content-protection retrieval load <数据源.yaml> --by <人员>     # 载入数据源、成员和文档。没有人登录时，新的文档等待放行。退出码 1 表示有文档等待人工处理
uv run content-protection retrieval ask --user <用户> <问题>           # 需要模型端点
uv run content-protection retrieval take-down <来源或文档> --reason <原因>
uv run content-protection retrieval release <文档或来源> --by <人员>   # 人工放行一篇文档，或恢复一个来源。同一变更分几次放行时，加同一个 --change <变更单号>
uv run content-protection retrieval release-batch <来源> --by <人员>   # 看过清单，一次放行这个来源中下线的文档
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 按用户身份检索并同步 ACL；来源标签；T4 内容隔离；入库扫描；记忆写入管控；按源或按文档下线；租户隔离 |
| 怎样起作用 | 拦截、记录。前提：应用只经它检索，并传入已验证的用户和会话等级 |
| 完全做到的控制 | [APP-17](../../solution/scenarios/06-ai-applications-rag.md) |
| 部分做到的控制 | [APP-02](../../solution/scenarios/06-ai-applications-rag.md)：每个数据源要登记信任等级和数据等级才能导入；信任等级由登记人填写，不核对内容作者，客户工单写成 T2 时程序不会发现<br>[APP-07](../../solution/scenarios/06-ai-applications-rag.md)：用随机分隔符包裹文档，T3 和 T4 文档的标题和正文都插入标记，系统提示声明分隔区内只是数据；只处理文字，不处理图片、截图、音频和文件中的文字，也不处理转写、识别后的内容和邮件、日历等渠道<br>[APP-05](../../solution/scenarios/06-ai-applications-rag.md)：排序前按用户和 ACL 过滤，可导入完整 ACL；不验证调用方传入的用户身份，不自动与源系统同步，不管工具调用<br>[IAM-09](../../solution/security-domains/13-identity-access-secrets.md)：摄入前剔除文档中的密钥；不负责调用时注入密钥<br>[APP-06](../../solution/scenarios/06-ai-applications-rag.md)：附加来源、文档编号、信任和数据等级；没有作者类型<br>[APP-13](../../solution/scenarios/06-ai-applications-rag.md)：按租户过滤索引；记忆和日志没有按租户隔离，租户来自参数<br>[APP-14](../../solution/scenarios/06-ai-applications-rag.md)：按用户隔离，污染会话不能写入，记忆条目保留来源等级，没有记录的按 T4；等级由调用方传入，不验证<br>[BIZ-05](../../solution/scenarios/08-ai-business-decisions.md)：没有检索结果时不回答，并标记无引用的回答；不拦截它，来源无审批<br>[DAT-03](../../solution/security-domains/10-data-security-privacy.md)：入库扫描并隔离可疑文档；没有来源审查，所有者可以为空<br>[DAT-15](../../solution/security-domains/10-data-security-privacy.md)：下线受影响的来源或文档；不评估影响范围，不跟踪通知时限<br>[APP-15](../../solution/scenarios/06-ai-applications-rag.md)：记录用户、租户、文档编号、内容版本和信任等级；不记录提示模板版本、资源接口的授权结果和返回对象，不写明字段不适用的原因，不对账，也不统计填充率<br>[DAT-11](../../solution/security-domains/10-data-security-privacy.md)：每次入库的内容有不可变的版本，检索记录引用它；不记录处理步骤和下游使用者，不保存旧版本的正文 |
| 设计参考 | 云检索服务的文档级权限 |
| 验证 | 自动化测试 |
| 局限 | 使用关键词检索，不是向量检索；权限从文件同步，有延迟；入库时标题和正文一起脱敏、定级和检查注入，只接受纯文本；改写超过四成、翻译或缩写后的内容认不出来；很短的文档只比较是否完全相同；人工改写过的摘要没有写 `derived_from` 时，按原始文档处理，不知道它的来源；分隔和标记只能降低注入成功率 |
| 引入的风险 | **权限同步错误会批量泄露。** 索引是全公司文档的副本，泄露影响大于单个系统。向量和缓存也能还原内容。AI 让过去"没人找得到"的文档变得好找。 |
| 实现难点 | **权限随时变化，索引总有延迟。** 源系统的权限模型各不相同，有继承、群组和外部共享。撤权后，索引、缓存和会话都要更新。原有的过度共享会被直接暴露。 |
| 降低方法 | 查询时再到源系统核对权限。上线前先清理过度共享的文档。支持按来源立即下线 |
| 生产选择 | 自研。示例：向量库的元数据过滤能力 + 自研检索中间件 |

### <a id="k10"></a>K10 敏感数据识别与 DLP

**识别敏感数据和公司代码，并生成可用的脱敏数据。**

关键词找不到改写过的代码，也分不清真实客户和示例数据。

MVP 能做到：

- 按密钥、个人信息和指纹给内容定级。
- 登记代码仓库和机密文档的指纹。改名或改写一部分后仍能识别。替换已登记的内容或降低等级，要求安全人员、管理员或复核人登录。
- 精确匹配客户表：主字段和一个辅助字段属于同一行时才命中。
- 只保存带密钥的哈希，不保存原文。读不懂的文件按不允许处理。
- 生成测试数据：同一个值得到同一个假值，表之间仍能关联。

```bash
uv run content-protection sensitive-data register <代码仓库> --level L3
uv run content-protection sensitive-data check <准备上传的文件>
uv run content-protection sensitive-data mask 客户.csv --project <项目> --columns '{"姓名": "name", "手机": "phone"}'
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 提示和上传文件检测；L3 字段自动脱敏；日志脱敏；输出敏感数据检测；训练数据清洗 |
| 怎样起作用 | 检查、生成。前提：由 K06 等产品调用，并执行脱敏或拒绝 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [USE-07](../../solution/scenarios/04-employee-ai-assistants.md)：检查网关中的提示；文件只能用命令检查，不在网关执行<br>[USE-09](../../solution/scenarios/04-employee-ai-assistants.md)：自动脱敏手机号和邮箱；不脱敏姓名和金额<br>[DAT-06](../../solution/security-domains/10-data-security-privacy.md)：脱敏号码并假名化 CSV；不能删除字段，不去除文本中的姓名<br>[AUD-02](../../solution/security-domains/14-ai-assisted-security-audit.md)：脱敏密钥、号码和登记的精确值（包括跨空格和分隔符、Office 文档中的值）；不去除没有登记的姓名和用自己的话复述的内容<br>[PDL-02](../../solution/lifecycle/20-product-lifecycle.md)：分级并脱敏号码和密钥；不去除姓名，不写保留时间<br>[PDL-15](../../solution/lifecycle/20-product-lifecycle.md)：扫描并脱敏号码、密钥和登记的精确值；不去除没有登记的姓名，不生成合成数据<br>[CLD-19](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：登记代码指纹并在模型网关检测；改变量名后匹配不到 |
| 设计参考 | 文档指纹和精确匹配 |
| 验证 | 自动化测试 |
| 局限 | 找不到用自己的话复述的内容；不识别图片；没有终端代理。Office 文档用 XML 解析器流式读取，按文件声明的编码（UTF-8、UTF-16）解码，由解析器本身拒绝任何 DTD 和实体声明；也读取常见文字属性（如 `string`、`val`、`title`、`descr`、`alt`）；解压后超过 100 MB、超过 10000 个成员或取出的文字超过 5000 万个字符时拒绝；不读取 PDF，不识别图片中的文字；精确匹配把相邻 2 至 4 个词按空格、连字符、括号、斜杠和点拼接后再查，分隔符更多或顺序打乱的值找不到；没有登记的姓名只能靠规则，找不到 |
| 引入的风险 | **查看员工内容；误拦逼出旁路。** 产品读取员工输入的全部内容，涉及隐私。样本指纹库就是敏感数据的清单。误拦多时，员工改用手机拍照。 |
| 实现难点 | **复述和图片识别不了。** 员工用自己的话复述商业秘密时，没有特征可以匹配。代码片段、截图和语音更难。同一段内容，发给公司模型可以，发给外部不可以。 |
| 降低方法 | 先提示，再阻断。启用前告知员工（USE-17）。只保存命中类型，不保存原文。同时提供能处理这类数据的公司工具 |
| 生产选择 | 采购 + 开源。示例：企业 DLP；Microsoft Presidio |

### <a id="k11"></a>K11 密钥管理与密钥扫描

**保管 AI 应用的密钥，并检查密钥在哪里、谁在用、有没有泄露。**

AI 让密钥出现在提示、日志、工作流和前端代码中。被盗的模型密钥会直接产生费用。

MVP 能做到：

- 保存、轮换、回滚、确认吊销和删除客户的密钥都要求本人登录。
- 加密保存。按 Agent 授权，使用时签发限时租约。配置文件只写 `vault://` 引用。
- 真实密钥可以只放在公司的 HashiCorp Vault（KV v2）中，本机只有引用、授权名单和租约。授权、停用和审计的规则相同，不缓存值，连不上时拒绝。
- 轮换时保留旧值一段时间。旧值在提供方吊销并确认后，轮换才算完成。
- 在 OpenAI 和 Anthropic 吊销旧值：先显示提供方登记的名称、项目、最后使用时间（只有 OpenAI 给出）和登记过的使用位置，由人输入编号确认。吊销以后读回状态，显示永久失效才记为"已吊销"。其他提供方仍由人吊销。
- 已停用、泄露或吊销的值不能再保存，换一个条目名称也不行。
- 拒绝已经属于另一个值的提供方编号。只比较这几种写法：`key_…`、`proj_…/key_…`（OpenAI）和 `apikey_…`（Anthropic）。其他写法照样保存，不做这项检查。
- 停用外部 Vault 的条目时，读取现在的版本和最多 20 个以前的版本，全部列为等待吊销。没有读到的写明，由人核对。
- 登记密钥还放在哪些平台，例如 CI 和云函数。开始吊销或确认吊销以后，这些位置列为等待更换，由人逐个确认。密钥只是停用时，`places --open` 不列出它的位置，要用 `places --key <名称>` 查看。
- 客户自带的密钥按客户隔离，可以一次全部删除。
- 审计清单：负责人、共用、超期、负责人离职和没有消费上限的密钥，以及还在使用的已泄露或吊销的值（KEY08）。
- 检查应用代码：前端密钥、写入日志或提示、没有登录检查的模型代理接口。
- 扫描仓库和提交历史。把提供方用量与网关日志对账，找出网关之外的使用。

```bash
uv run credential-management put <名称> --agent <Agent> --owner <负责人> --provider <提供方>   # 值从终端读取
uv run credential-management link-external --help                                             # 登记 Vault 中的密钥，配置见 examples/external-vault.yaml
uv run credential-management check-external                                                    # 检查与 Vault 的连接；已停用的条目，以及值已泄露或吊销的条目，也算问题（退出码 2）
uv run credential-management pending-revocations                                               # 等待吊销的旧值和它们的编号
uv run credential-management revoke-at-provider <编号> --by <安全人员>                          # 吊销并读回状态。登记的编号要写成 proj_…/key_…（OpenAI）或 apikey_…（Anthropic）
uv run credential-management confirm-revocation <编号> --by <人员>                              # 其他提供方和外部 Vault：由人吊销以后确认
uv run credential-management add-place <名称> --platform <平台> --purpose <用途> --owner <负责人> --by <人员>   # 登记使用位置
uv run credential-management places --open                                                     # 开始吊销或确认吊销以后，还没有确认更换的位置；换好以后用 confirm-place
uv run credential-management audit
uv run credential-management app-check samples/appkeys/bad
uv run credential-management scan <仓库> --history
uv run credential-management reconcile samples/appkeys/usage.csv
uv run credential-management disable <名称> --reason <原因>                                    # 先停用，再调查
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 集中托管密钥；短期令牌签发；扫描代码、提示模板、知识库、日志、训练集中的密钥；AI 应用的密钥清单、轮换、客户密钥隔离和用量对账 |
| 怎样起作用 | 检查、记录。前提：由 CI 阻止合并；由人启动吊销，并导出用量 |
| 完全做到的控制 | [IAM-22](../../solution/security-domains/13-identity-access-secrets.md) |
| 部分做到的控制 | [DEV-10](../../solution/scenarios/05-ai-assisted-development.md)：加密保存并按 Agent 授权取用；不签发短期令牌，租约到期后值仍有效<br>[DAT-07](../../solution/security-domains/10-data-security-privacy.md)：扫描文本文件中的密钥；跳过 2 MB 以上的文件，不阻止写入<br>[OUT-07](../../solution/security-domains/12-ai-output-security.md)：扫描密钥和密钥的用法；不做通用的静态安全扫描<br>[IAM-04](../../solution/security-domains/13-identity-access-secrets.md)：发现共用的密钥和未登记的上限；不检查账号或项目是否分开<br>[IAM-09](../../solution/security-domains/13-identity-access-secrets.md)：在调用时注入，并检查写进提示的密钥；知识库中的密钥由 K09 剔除<br>[IAM-10](../../solution/security-domains/13-identity-access-secrets.md)：提示超期，跟踪未吊销的旧值；在 OpenAI 和 Anthropic 吊销并读回状态。不自动生成和更换密钥，不支持其他提供方，不用旧值调用来验证失效<br>[IAM-11](../../solution/security-domains/13-identity-access-secrets.md)：扫描文本文件和 Git 历史，并列出没有扫描的文件；不读 Office 文档<br>[IAM-15](../../solution/security-domains/13-identity-access-secrets.md)：停用库中的密钥，列出 24 小时内的使用者，在 OpenAI 和 Anthropic 吊销，跟踪登记过的使用位置；不自动触发，不支持其他提供方，不检查泄露期间的使用日志，看不到没有登记的位置<br>[IAM-16](../../solution/security-domains/13-identity-access-secrets.md)：登记各项信息和使用位置并检查缺项，拒绝已经属于另一个值的编号，但只比较 `key_…`、`proj_…/key_…`（OpenAI）和 `apikey_…`（Anthropic）；缺少提供方密钥编号时不提示，不与提供方的密钥列表比对<br>[IAM-17](../../solution/security-domains/13-identity-access-secrets.md)：发现客户端密钥和无登录的代理；不检查用户限额，不签发临时令牌<br>[IAM-18](../../solution/security-domains/13-identity-access-secrets.md)：发现日志、网址和子进程中的密钥；不检查追踪平台和工作负载身份<br>[IAM-19](../../solution/security-domains/13-identity-access-secrets.md)：提示没有登记消费上限的模型密钥；不检查提供方的其他限制<br>[IAM-20](../../solution/security-domains/13-identity-access-secrets.md)：按客户加密、隔离和删除；客户编号由调用方传入，没有接入登录会话<br>[IAM-21](../../solution/security-domains/13-identity-access-secrets.md)：发现负责人离职的密钥；不按供应商或组件事件列出密钥，不计时<br>[CLD-02](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：扫描文件并由网关注入；不扫描镜像和快照，注入的是长期密钥<br>[CLD-36](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：加密保存上游密钥；自己不签发虚拟密钥。调用方的令牌和有效期由 K12 签发，模型范围和令牌预算由 K06 的调用方配置执行 |
| 设计参考 | Vault 的租约；OWASP 密钥管理指南 |
| 验证 | 自动化测试；以前在真实的 HashiCorp Vault 2.2.3 开发模式中测试过取值和停用。读取以前的版本只用模拟的 Vault 测试。生产模式和高可用的 Vault、Vault Agent **没有**测试。OpenAI 和 Anthropic 的吊销只用本机模拟的服务测试，**没有调用过真实的接口** |
| 局限 | 只在 OpenAI 和 Anthropic 吊销，需要管理员密钥，登记的编号要写成 `proj_…/key_…` 或 `apikey_…`，不支持经过代理访问；其他提供方由人吊销并确认，工具相信人的确认。值在外部 Vault 中时，工具可以吊销登记的编号，但不会自己记为"已吊销"，由人核对每个版本。Vault 已经丢弃或没有读到的版本，再次写入时工具认不出来。使用位置由人登记。用量文件由人导出；Vault 只支持 KV v2，不支持动态密钥；没有工作负载身份联合；主密钥是本机的明文文件（使用外部 Vault 时，密钥的值不在本机），没有 KMS 或 HSM，也没有主密钥轮换和全库重新加密；租约只记录时间，值交出后到期也不会失效，要靠提供方吊销；`disable` 不要求登录，日志记下操作系统账号，短时间内大量停用由 UC-39 告警；与被保护的 Agent 同一用户、同一台机器运行时，能直接改状态库的进程可以绕过它，生产环境要用独立账号或独立主机部署；代码检查会漏报和误报：企业自己前缀的密钥写成 `GATEWAY_KEY=…` 这样，没有引号，名称也不是 `API_KEY`、`SECRET_KEY` 等常见的几种时，扫描不报告 |
| 引入的风险 | **密钥集中在一处；轮换造成中断。** 密钥库失守等于全部密钥失守。扫描结果中有密钥位置，需要严格限制访问。吊销以后，没有登记的应用会停止。能吊销密钥的管理员密钥失守时，攻击者可以让全部应用停止。 |
| 实现难点 | **不知道谁还在用旧密钥。** 很多提供商只有长期密钥，不支持短期凭证。应用一旦拿到密钥，库就管不到它的去向。"第一个密钥"从哪里来没有完美答案。 |
| 降低方法 | 优先使用工作负载身份，不发密钥。由网关注入，应用看不到值。轮换时新旧并存，确认无人使用后再吊销 |
| 生产选择 | 采购或开源。示例：HashiCorp Vault、云 KMS / Secrets Manager；gitleaks、TruffleHog |

### <a id="k12"></a>K12 非人类身份与短期凭证

**给每个 Agent 一个身份，签发短期、限定用途的令牌。**

多个 Agent 共用一个服务账号时，日志分不清是谁做的，也不能只停用其中一个。

MVP 能做到：

- 用公司账号登录（OIDC，`nonhuman-identity company-login`）：核对签发方、受众、有效期和签名，再对应到人员目录中的人员。用户组只能确认已登记的角色，不能提升角色。
- 员工运行 `nonhuman-identity company-login token …`，在浏览器登录后取得 AI 网关的令牌，有效期不超过 1 小时，不保存到文件。`nonhuman-identity company-login serve` 供网关逐个请求核对签名、受众、有效期和人员状态。
- 工作负载身份：Kubernetes 或 CI 签发的短期令牌代替 Agent 的客户端凭证。签发方、受众和主体要完全一致，一个工作负载只对应一个 Agent。
- 委托链：一个 Agent 把任务交给另一个时，令牌中写明完整的链。最多 3 个 Agent，不能成环。范围和有效期只能缩小。链上任何一个 Agent、负责人或员工停用，整条链失效。
- 权限取交集：资源方调用 `authorise()` 时，员工和 Agent 都有权限才放行。员工的权限用 `nonhuman-identity person-rights` 登记，由安全人员或管理员登录后办理，不能给自己授权。
- 只为批准仍然有效的资产创建身份。复审到期，或批准依赖的风险接受到期，都不能创建。授权写明受众和范围。
- 每次签发令牌时重新检查资产的批准。资产未登记、未批准或例外失效，立即拒绝。只是复审到期时，默认有 7 天宽限期（建议值，用 `ADSS_REVIEW_GRACE_DAYS` 修改，0 表示没有）：照常签发，每次产生一条事件，由 UC-24 告警；过了宽限期拒绝。
- 令牌只对一个下游资源有效，不能转给另一个资源使用。
- 代表用户的 Agent 没有用户令牌就拿不到权限。令牌同时写明用户和 Agent。
- 高风险权限按次申请，由人批准（JIT）。一次申请只能是一个范围，受众和范围只允许小写字母、数字和 `: . _ / -`，拒绝空格、通配符和 admin、all 等总括名称。令牌不会比批准的有效期更长。
- 代表用户的令牌在校验时核对用户仍然在职，用户停用后立即失效。
- 创建身份、登记定时任务和恢复身份都要求登录。吊销不要求登录，日志记下操作系统账号。
- 一次吊销一个身份的全部令牌。找出长期不用的身份。
- 负责人离职当天，他名下没有移交的身份立即不能换取令牌，已签发的令牌失效，登记的定时任务也不能运行。
- 误报撤销时（K17 的 `undo`），这次处置吊销的身份一并恢复，并签发新的密钥。旧的密钥和令牌仍然无效。身份还有其他停止原因时不恢复。
- 按人列出名下的身份、密钥和定时任务，逐项移交、停用或批准限时的例外（最多 30 天）。移交身份时更换客户端凭证。
- 同时列出依赖此人批准的记录：批准过的限时例外、风险接受、没有完成的复核、等待放行的核验、允许自动关闭告警的授权。人员停用后这些批准立即不再计入。调岗后，新角色无权批准的也不再计入。每一项写明由谁重新确认；用 `nonhuman-identity offboarding stop …` 结束不再需要的。
- 查员工授权给外部应用的权限（`nonhuman-identity application-grants`）。这类数据从云到云，不经过员工的电脑。导入 Google Workspace 的名单（GAM 导出）和 Microsoft Entra 的名单（Graph 导出）。
- 与批准清单比较，只按应用编号认应用。列出没有批准的 AI 应用、超出批准的权限、过了复核日期的批准，以及权限高但不认识的应用。不认识的权限转人工。
- 报告只写人数。查看人员要由安全人员或管理员登录，并写入审计日志。不检查员工用这些应用做了什么。
- 写出管理员要运行的删除命令，自己不连接 Google 和 Microsoft。删除后用新的导出核对：Google 要在后来的完整名单中有这个人、没有这个应用；Entra 要对每项授权单独查询，得到 404。其他情况写"没有核对"。
- 每次导入都写明这个租户还有多少要求删除的授权仍在或没有核对。有任何一项时，导入和 `list` 都返回 1。
- 要求删除的授权又出现时，重新列出并返回 1。应用已经批准、权限低时也一样。
- 名单没有读完时返回 1，不算通过。例如还有下一页、条数与总数不符，或者没有导出 Microsoft Graph 的应用权限。导出了别的名单、增量查询（delta）的回答，或者有不认识的主体类型时，拒绝导入，返回 3。

```bash
uv run nonhuman-identity agent create <Agent> --asset <资产> --owner <负责人> --mode obo --grant crm-api=read
uv run nonhuman-identity agent request-jit <Agent> --audience <资源> --scope <范围> --for <受益人> --reason <原因>
uv run nonhuman-identity agent approve-jit <编号> --by <人员>
uv run nonhuman-identity agent revoke <Agent> --reason <原因>
uv run nonhuman-identity agent stale
uv run nonhuman-identity company-login check examples/company-login.yaml   # 检查公司登录的配置
uv run nonhuman-identity company-login token --issuer <登录地址> --client-id <客户端编号>   # 员工取得 AI 网关的令牌
uv run nonhuman-identity agent bind-workload --help                       # 用 Kubernetes 或 CI 的短期令牌代替客户端凭证
uv run incident-response agent-risk                                       # 哪些 Agent 的风险高，原因是什么。先运行 detection run
uv run nonhuman-identity offboarding add-task <任务> --agent <Agent> --owner <负责人> --schedule <时间>
uv run nonhuman-identity offboarding may-run <任务>   # 调度器在每次运行前调用
uv run nonhuman-identity offboarding list <人员>      # 名下的每一项和状态
uv run nonhuman-identity offboarding transfer identity <Agent> --to <新负责人> --by <人员>
uv run nonhuman-identity application-grants import-google <名单.csv> --tenant <公司域名> --exported-at <导出时间> --by <人员>
uv run nonhuman-identity application-grants import-entra --grants <授权.json> --principals <应用.json> --app-roles <应用权限.json> --tenant <租户> --exported-at <导出时间> --by <人员>
uv run nonhuman-identity application-grants list --approved examples/approved-applications.yaml   # 有要处理的应用时返回 1
uv run nonhuman-identity application-grants remove <应用编号> --provider google --tenant <公司域名> --by <人员>   # 登记，并写出管理员要运行的命令
uv run nonhuman-identity application-grants check-request --tenant <租户>    # 核对 Entra 删除结果的查询；回答用 import-check 导入
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 企业 SSO；非人类身份；OAuth 范围审查；受众限定令牌；令牌交换；JIT 提权；按身份一键吊销 |
| 怎样起作用 | 拦截、记录。前提：下游资源调用令牌校验；对接企业 SSO |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [AGT-10](../../solution/scenarios/07-agent-automation.md)：签发短期、限定范围的令牌；不能阻止使用个人长期令牌或共享账号<br>[MDL-09](../../solution/security-domains/09-model-security.md)：签发并校验令牌，为 LiteLLM 部署逐个请求核对员工的令牌；转发由 K06 或 LiteLLM 完成<br>[IAM-01](../../solution/security-domains/13-identity-access-secrets.md)：独立身份绑定负责人和资产，签发令牌时核对资产的批准，复审到期有宽限期和告警；不登记用途<br>[IAM-03](../../solution/security-domains/13-identity-access-secrets.md)：拒绝通配范围；不把范围对应到工具，也没有范围评审<br>[IAM-05](../../solution/security-domains/13-identity-access-secrets.md)：令牌最长 1 小时，可以用平台签发的短期令牌代替客户端凭证；旧的客户端凭证仍可使用，单次调用不限 15 分钟<br>[IAM-06](../../solution/security-domains/13-identity-access-secrets.md)：令牌只限一个受众，多人网关（K07）用它换取下游令牌；其他 MCP Server 要自己接入<br>[IAM-08](../../solution/security-domains/13-identity-access-secrets.md)：Agent 和受益人不能批准提权；创建身份和授权要求本人登录，不限制角色，也不核对这个人是不是这个系统的负责人<br>[IAM-12](../../solution/security-domains/13-identity-access-secrets.md)：记录令牌签发、委托和拒绝的全部字段，凭证代理（K15）记录每次使用；其他资源方的使用不记录<br>[IAM-13](../../solution/security-domains/13-identity-access-secrets.md)：负责人离职的身份当天停止使用，并列出 90 天未用的身份；90 天未用的不自动停用，不分析范围；外部应用的授权可以列出来复核，但没有应用的负责人，也不判断是否长期不用<br>[IAM-14](../../solution/security-domains/13-identity-access-secrets.md)：一次吊销令牌、客户端凭证、工作负载绑定和提权；不停用 K11 中的 API Key<br>[IAM-23](../../solution/security-domains/13-identity-access-secrets.md)：令牌写明用户、Agent 和最多 3 级的委托链，权限只能缩小；负责人离职后没有核销的，拒绝签发令牌和运行任务；没有群聊规则和触发来源<br>[AGT-17](../../solution/scenarios/07-agent-automation.md)：下一个 Agent 只得到委托方权限的一部分；不给 Agent 之间的消息标信任等级，不验证其他组织的 Agent<br>[AGT-23](../../solution/scenarios/07-agent-automation.md)：停止一个 Agent 后，经过它的委托链全部失效；停止状态不跨主机<br>[AUD-22](../../solution/security-domains/14-ai-assisted-security-audit.md)：提供短期凭证和吊销；不提供隔离环境、记录导出和销毁<br>[USE-16](../../solution/scenarios/04-employee-ai-assistants.md)：人员停用时列出名下的身份、密钥和定时任务，逐项移交、停用或批准例外，没有核销的任务不能运行；列出此人批准的例外和风险接受、没有完成的复核和核验、自动关闭告警的授权，停用后不再计入；这部分只看 ADSS 自己的记录；不停用 AI 账号，不撤销外部平台的连接器令牌，不转移共享资产<br>[IAM-07](../../solution/security-domains/13-identity-access-secrets.md)：提权按单次任务申请，经人工批准，最长 15 分钟，到期自动失效，一次提权只换一个令牌；不知道哪些范围属于 R3，创建身份时仍可以授予常驻的高权限<br>[USE-05](../../solution/scenarios/04-employee-ai-assistants.md)：列出每个外部应用实际得到的权限，并与批准的范围比较；没有审批流程，批准清单由人维护；看不到 AI 工具内部的连接器配置<br>[USE-14](../../solution/scenarios/04-employee-ai-assistants.md)：列出授权，提示过了复核日期的批准，记录要求删除和核对的结果；没有季度提醒，不看授权是否长期不用，不包括浏览器扩展 |
| 设计参考 | RFC 8693；MCP 授权规范 |
| 验证 | 自动化测试；真实的 Dex 2.45.0 网页登录，k3s 1.34.1 的服务账号令牌。AI 网关的员工令牌只用本机的假身份提供方测过。**没有**接过 Keycloak、Entra ID、Okta 和真实的 CI 令牌。外部应用的授权只用编造的名单测过，**没有**用真实的 Google 或 Entra 租户试过 |
| 局限 | 资产的批准只在签发令牌时检查，批准失效以前签发的令牌，到期前（最长 1 小时）仍然可用，要立即停止时由人吊销；修改资产会使它回到待批准，它的身份随即不能取得令牌，所以先准备好评审再修改；只支持一个公司登录提供方，不同步企业目录，人员要先在人员目录中登记；不检查多因素认证，没有单点登出；平台令牌在有效期内可以重复使用；用公钥文件时，集群换密钥后要人工更新；不是完整的 OAuth 服务器；签名密钥在本机；服务身份的客户端密钥长期有效，要人工轮换；令牌的范围只取自 Agent 的授权，只有资源方调用 `authorise()` 时才与用户的权限求交集；下一个 Agent 用自己的服务身份取令牌时，委托链在那里断开，看不出来；定时任务由人登记，没有登记的任务看不到，调度器不调用 `offboard may-run` 时也拦不住；`may-run` 只核对负责人和身份，不核对资产的批准，资产暂停后任务仍可能启动，但是取不到新令牌；负责人离职后，他名下的密钥只列为未核销，仍可取用；哪些权限属于 R3、必须走 JIT，由授权时决定，程序不检查。外部应用的授权：能按编号确认的 AI 应用只有 3 个，都在 Entra；Google 上只能按名称猜测，可能漏掉，也可能猜错；导出时间由导入的人填写，有意写错时发现不了；名单被手工删过行，或按行筛选过时，不一定能发现；GAM 不加 `csv_output_users_audit true` 时不列出没有授权的人，删掉唯一授权的人只能写"没有核对"；已停用或删除的员工不在名单中，他们的授权一直是"没有核对"；Entra 的应用权限要另外导出，只包括导出的那些 API；要阻止新的授权，在 Google 的"API 控件"和 Entra 的"用户同意设置"中配置；只有一个应用或一个人有授权的租户，一直显示"没有读完"，由人确认；删除授权后，Entra 已经发出的访问令牌在到期前仍然有效；Entra 的名单不能确认删除，所以登记删除以后，在 `import-check` 得到 404 之前，`import-entra` 一直返回 1。员工的网关令牌没有绑定设备，被复制后，到期或停用之前可以在另一台电脑上使用 |
| 引入的风险 | **签发服务失守可以冒充任何 Agent。** 身份服务是新的信任根。代表用户的令牌带着用户的权限，高权限用户的 Agent 风险最大。身份数量快速增长，没有人清理。 |
| 实现难点 | **谁在操作，难以说清。** 很多 SaaS 的令牌只记录用户，不记录 Agent。多个 Agent 层层委托后，原始操作人容易丢失。Agent 的任务事先不确定，最小权限难以定义。 |
| 降低方法 | 权限取用户与 Agent 的交集。令牌同时写明用户和 Agent。没有明确操作人的触发方式按 IAM-23 处理 |
| 生产选择 | 采购 + 配置。示例：企业 IdP（例如 Entra ID、Okta）；OAuth 2.0 令牌交换（RFC 8693）；SPIFFE / SPIRE |

### <a id="k14"></a>K14 一次性执行沙箱

**在用完即弃的环境中运行 Agent 和不可信的程序。**

在开发者主机上，Agent 能读到全部凭证。一次注入就能把它们带走。

MVP 能做到：

- 在工作目录的副本上运行。结束后删除。不继承主机的环境变量。
- 放置诱饵凭证。程序读取或外发诱饵时，判为恶意。
- 网络只能经过出站代理（K15）。Docker 后端的容器没有网卡，只能通过一个中转容器连接代理，所以 `--allow` 在两种后端都有效。
- 可以让沙箱中的 Agent 使用凭证代理（`--credential-proxy`）：能访问允许的服务，拿不到真实密钥。
- 限制磁盘用量（默认 4 GB，`ADSS_SANDBOX_DISK_MB`）。
- 运行结束后，列出会让宿主机的 Git 执行命令的配置，包括沙箱中新建的嵌套仓库。
- 没有可用的沙箱时停止运行，不降级。

```bash
uv run execution-isolation sandbox run --workdir <目录> --allow pypi.org -- <命令>
uv run execution-isolation sandbox probe <Skill 目录>               # 运行自带的脚本，记录行为
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 任务级容器或虚拟机；无长期凭证；任务结束销毁；用于自动模式、stdio MCP、PoC 和插件动态测试 |
| 怎样起作用 | 拦截、检查。前提：由使用者或平台把命令放进沙箱运行 |
| 完全做到的控制 | [AUD-08](../../solution/security-domains/14-ai-assisted-security-audit.md)、[CLD-16](../../solution/lifecycle/21-cloud-deployment-external-ai.md) |
| 部分做到的控制 | [DEV-07](../../solution/scenarios/05-ai-assisted-development.md)：提供不含主目录和凭证的沙箱；不限制自动模式只在其中使用<br>[SCM-04](../../solution/security-domains/11-ai-supply-chain.md)：记录联网尝试、写文件、诱饵外泄（包括常见编码）和诱饵文件被打开；不记录其他读文件、子进程和环境变量<br>[SCM-16](../../solution/security-domains/11-ai-supply-chain.md)：记录沙箱内的联网和诱饵外泄；不监控日常运行，不比对基线<br>[AUD-22](../../solution/security-domains/14-ai-assisted-security-audit.md)：提供一次性隔离；不能访问内网副本，不管理短期凭证和记录导出<br>[CLD-14](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：提供不含日常凭证的一次性沙箱；没有虚拟机级隔离<br>[CLD-21](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：在沙箱中放诱饵并查外泄；不放入真实仓库，离开后不能发现使用<br>[CLD-24](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：试运行并记录联网和写文件；自身不与声明比对 |
| 设计参考 | sandbox-runtime、gVisor |
| 验证 | 自动化测试；Docker 后端在 Linux 的真实 Docker 中运行过，包括与凭证代理一起运行；macOS 后端的本轮改动、Docker Desktop 和 cgroup v2 **没有验证** |
| 局限 | macOS 后端使用系统自带的沙箱命令，该命令已被标为弃用；Docker 后端要求镜像中有 `python3`，只支持本机的 Docker，镜像按标签而不是摘要引用；程序能看出自己在沙箱中，只在特定日期或参数下才作恶的行为看不到；绕过代理的直接连接只计数，不知道目标；容器中的 1 号进程可以被同一用户的程序修改；本工具被强制终止时会留下容器；macOS 上用 `setsid` 脱离的进程可能继续运行；Git 配置只按已知的名称查找；`--credential-proxy` 不核对那个端口是不是凭证代理；强隔离使用 microVM 或 gVisor；拒绝全部内网地址，所以不能直接用来测试内网副本；命令行运行的任务都使用名称 `sandbox`，停止开关要对这个名称执行。诱饵外泄按原文、大小写、倒序、十六进制、ROT13 和 Base64 查找，加密、压缩或拆开发送的找不到；诱饵文件被打开靠访问时间判断，文件系统关闭访问时间时看不到，环境变量中的诱饵被读取也看不到。macOS 后端禁止改动诱饵文件和它们所在的目录（包括改回访问时间）；Docker 后端以非 root 用户运行时，脚本可以改回诱饵文件的访问时间，以 root 运行时诱饵文件仍归 root。动态测试运行常见扩展名的脚本和带 `#!` 的文件，不能运行的代码（二进制、PowerShell、TypeScript、没有解释器的脚本）和超过 20 个的脚本列为发现。macOS 后端拒绝读取 `/Users` 和主目录，但系统目录（例如 `/etc`）仍可读；Docker 后端以宿主机当前用户运行，沙箱目录只有这个用户能访问 |
| 引入的风险 | **被当作绝对边界；逃逸后影响宿主机。** 沙箱为了可用会挂载目录、凭证和网络，每一项都是出口。配置失败时，一些工具会自动改为无沙箱运行。 |
| 实现难点 | **隔离越强，Agent 越难工作。** 共享内核的容器不能抵抗内核漏洞。Agent 需要装依赖、连内网和跑浏览器，白名单越开越大。沙箱内写的文件，会被沙箱外的程序执行。 |
| 降低方法 | 高风险任务使用独立内核。沙箱内不放真实凭证。启动失败就停止（CLD-16）。产物先检查再带出 |
| 生产选择 | 开源或采购。示例：Dev Containers、gVisor、Firecracker |

### <a id="k15"></a>K15 出站控制与终端检测

**默认拒绝出站，只放行每个 Agent 需要的域名。**

数据外泄需要一条出去的路。限制出站后，多数注入攻击拿不到数据。

K15 由两个工具组成，分开安装和升级：出站代理在 `execution-isolation` 中，凭证代理是 `credential-proxy`。凭证代理是常驻的网络服务，持有真实密钥；沙箱运行不可信的程序。两者不应装在一起。

MVP 能做到：

- 每个 Agent 一份白名单，用代理密码识别 Agent。
- 拒绝内网地址、云元数据地址和直接使用 IP 的请求。域名只解析一次，防止重绑定。
- 先用审计模式观察，再由人缩短清单，最后改为阻断。
- 记录域名和字节数，并限制单个连接和每小时累计的上传量。
- IPv6 中可以通到 IPv4 或内网的地址（NAT64、SIIT、6to4、Teredo、IPv4 兼容地址）一律拒绝。
- 代理密码至少 16 个字符，从环境变量读取，不能为空，按常量时间比较。认证失败写入审计日志，同一地址一分钟失败 20 次后直接拒绝。
- 凭证代理（`credential-proxy`）：Agent 只有 K12 的短期令牌。代理核对 Agent、服务、方法和路径，再从密钥库（K11）取出真实凭证，加到请求中。Agent 的环境里没有 GitHub 令牌和 API Key。
- 凭证代理能分开 Git 的读和写，按仓库授权。不跟随跨主机的跳转，拒绝内网地址。返回内容中出现真实凭证时遮盖。停止开关会切断正在进行的请求，请求结束后才报告停止已生效。
- 凭证代理按 Agent 和服务限制每分钟请求数和每小时上传量，同一主机的全部进程合计。修改配置后约 2 秒生效，新配置有错时继续用旧的；被移除的权限立即切断正在进行的请求。
- 凭证代理可以经过公司的上级代理，上级代理看不到真实凭证。
- 限制总并发和每个 Agent 的并发连接，空闲连接超时关闭。停止开关每个 Agent 每秒只查一次数据库，查询出错按已停止处理。

```bash
uv run execution-isolation egress serve examples/egress.yaml
uv run execution-isolation egress baseline coding-agent            # 审计模式中见到的域名
uv run credential-proxy check examples/credential-proxy.yaml   # 每个 Agent 能用哪些凭证做什么
uv run credential-proxy serve examples/credential-proxy.yaml
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 出站域名白名单；推理服务不暴露公网；EDR 中的 AI 工具专项规则 |
| 怎样起作用 | 拦截、记录。前提：用防火墙或沙箱强制全部流量经过代理 |
| 完全做到的控制 | 没有 |
| 部分做到的控制 | [CLD-10](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：经过代理的连接默认拒绝，按 Agent 白名单放行，拒绝内网、云元数据和可以通到它们的 IPv6 地址；不配置防火墙和网络策略，不经过代理的流量不受控<br>[DEV-11](../../solution/scenarios/05-ai-assisted-development.md)：本机代理默认拒绝；不能设置厂商云端会话的出站<br>[SCM-16](../../solution/security-domains/11-ai-supply-chain.md)：按 Agent 记录出站域名；不区分插件，不监控凭证访问，不比对基线<br>[AUD-20](../../solution/security-domains/14-ai-assisted-security-audit.md)：限制域名、端口、内网地址和并发连接，凭证代理还限制方法、路径、每分钟请求数和每小时上传量；出站代理没有请求速率上限，不跨主机合计<br>[CLD-02](../../solution/lifecycle/21-cloud-deployment-external-ai.md)：真实凭证不进入 Agent 的环境，由代理在请求中加入；不检查镜像和快照<br>[IAM-09](../../solution/security-domains/13-identity-access-secrets.md)：Agent 只持有短期令牌，长期凭证留在密钥库；不能阻止使用者另外放一个凭证进去<br>[IAM-06](../../solution/security-domains/13-identity-access-secrets.md)：真实凭证只发往配置中的一个主机；不验证上游是否检查受众<br>[IAM-12](../../solution/security-domains/13-identity-access-secrets.md)：记录每次使用凭证的 Agent、服务、方法和路径；不记录请求正文<br>[AGT-10](../../solution/scenarios/07-agent-automation.md)：Agent 用短期令牌换取一次请求的权限；不强制全部流量经过代理<br>[AGT-23](../../solution/scenarios/07-agent-automation.md)：停止开关切断正在进行的请求；不跨主机 |
| 设计参考 | Harden-Runner 的先观察后阻断 |
| 验证 | 自动化测试；凭证代理用真实的 git 2.43.0 和 gh 2.89.0 访问本机的 HTTPS 服务，在 K14 的 Docker 沙箱中运行过。性能见 [P08](../verification/P08-verification.md) 第 2.15 节。**没有**连接真实的 github.com |
| 局限 | 凭证代理：不检查请求正文，所以分不出 GraphQL 的读写和推送的分支；与代理同一用户运行的 Agent 能读到密钥库；遮盖只防意外回显，不防上游故意变形；返回内容的最后约 100 字节会延迟；不支持 Git LFS 和断点续传；上级代理不支持账号密码，使用它时域名由它解析，不再检查内网地址；吊销身份不切断已经打开的请求，停止开关和改配置会切断。出站代理：不解密 TLS，看不到内容，每个连接只有一条记录；白名单中的域名本身可以成为外泄通道；停止开关最多 1 秒后切断已建立的连接；只控制经过它的流量，强制流量经过代理要靠防火墙、网络策略或 K14 沙箱；每小时上传量记在共享状态库中，同一主机的多个代理实例合计计算，每个实例最多多发 256 KB 后才看到合计，不跨主机；明文 HTTP 的请求行和请求头也计入上传量；认证失败次数只记在单个代理进程的内存中，多实例或重启后不累计；出站代理没有请求速率上限，只限制并发连接数和上传量；与被保护的 Agent 同一用户、同一台机器运行时，能直接改状态库的进程可以绕过它，生产环境要用独立账号或独立主机部署 |
| 引入的风险 | **白名单域名成为外泄通道；误拦中断工具。** 代理知道每个 Agent 访问的全部地址。代理停止时，Agent 全部断网。团队为了省事会放行整个云存储域名。 |
| 实现难点 | **看不到加密内容。** 代码托管、对象存储和包仓库既必需，又能上传数据。解密 TLS 能看到内容，但会带来证书、隐私和兼容问题。工具的依赖域名经常变化。 |
| 降低方法 | 按任务而不是按公司设置白名单。允许下载的地址限制上传量。优先使用内部镜像 |
| 生产选择 | 采购 + 配置。示例：出站代理、云安全组、EDR |
