# 开源 AI 网关和 Agent 安全项目：扩展点、缺口和可做的附加件

> 调研快照，截至 2026-12-26，不再更新。

日期：2026-12-26。没有标记的内容：我打开了源代码、README 或包索引。源代码是各仓库默认分支当天的最新提交，提交号见第 5 节。
〔二手〕= 只看了搜索摘要。〔自报〕= 项目自己的说法。〔实测〕= 我在临时目录用真实的包运行过，没有改本仓库。
文件链接的前缀：`raw` = `https://raw.githubusercontent.com/<仓库>/HEAD/<路径>`。

> 更正（2026-12-26，实测之后）：agentgateway 的 webhook 收不到工具调用，所以不能用它拦截工具；Portkey 不能拦截流式回答，对 `/v1/responses` 也不运行护栏。第 1 名的方案已经实现为 `content-protection gateway-guardrails`，测试时用了真实的 LiteLLM、Portkey 和 agentgateway。ContextForge 和 DeerFlow 的插件实现为 `tool-gateway platform-decisions`。

## 0. 先说结论

1. 各家的扩展点很相似：把内容用 HTTP 发给外部服务，外部服务回答放行、改写或拒绝。我们的 K08 已经是这样的服务，只差"会说各家的格式"。
2. 很多网关的护栏只看**文字**，不看**工具调用**。new-api 的 `reply` 钩子和 agentgateway 的 LLM webhook 都是这样。我们的 `intent` 正是看工具调用。
3. "装了护栏"不等于"拦得住"。多个项目的默认值是只检测、出错放行，或流式先放行。K29 现在完全不查这些。〔实测〕
4. 内容检测本身不缺。LiteLLM 的护栏目录中有约 60 个子目录（多数是厂商接入）。再写一个注入检测器没有价值。

## 1. 基础设施（扩展点和许可证）

### 1.1 模型网关

| 项目 | 许可证 | 扩展点（准确接口） | 语言 | 来源 |
|---|---|---|---|---|
| LiteLLM 1.115.1（PyPI，2026-12） | MIT；`enterprise/` 目录另有许可证 | ① `CustomGuardrail.apply_guardrail(inputs, request_data, input_type, logging_obj)`；② `CustomLogger` 的 `async_pre_call_hook`、`async_post_call_success_hook`、`async_post_call_streaming_iterator_hook`；③ **Generic Guardrail API**：网关向 `<api_base>/beta/litellm_basic_guardrail_api` 发 POST，不需要写 Python 插件 | Python；③ 任何语言 | BerriAI/litellm：`litellm/integrations/custom_guardrail.py`、`custom_logger.py`、`litellm/types/proxy/guardrails/guardrail_hooks/generic_guardrail_api.py` |
| Higress | Apache-2.0 | proxy-wasm 插件（`wrapper.SetCtx` + `ProcessRequestHeadersBy` 等）；`ext-auth` 插件调用外部 HTTP 服务，`with_request_body: true` 时带请求正文 | Go、Rust | higress-group/higress：`plugins/wasm-go/extensions/`（`hello-world/main.go`、`ext-auth/README_EN.md`） |
| new-api | AGPL-3.0 | 单文件 JS 插件。钩子：`ingress`、`request`、`outbound`、`egress`、`reply`、`report`。前三个可以改写，`reply` 可以遮盖或停止，`report` 收到完整记录。`ingress`、`egress`、`reply`、`report` 可以用 `utils.fetch` 访问实例配置中的地址 | JavaScript | QuantumNous/new-api：`pluginkit/v1.md`、`pluginkit/v1.d.ts`、`plugins/tasks/request-filter/plugin.js` |
| one-api | MIT | 没有找到插件接口，只有 Go 中间件。默认分支最后一次提交是 2025-02 | Go | songquanpeng/one-api：`middleware/` |
| Kong | Apache-2.0（开源仓库） | `handler.lua` + `schema.lua` 插件；`pre-function`、`post-function` | Lua | Kong/kong：`kong/plugins/ai-prompt-guard/` |
| Envoy AI Gateway，现名 **Agent Router** | Apache-2.0 | Envoy 的 ext_authz、SecurityPolicy；MCP 路由的授权规则用 CEL 表达式和 JWT 声明 | 配置；任何语言的外部服务 | envoyproxy/ai-gateway：`README.md`、`internal/mcpproxy/authorization.go`、`site/docs/capabilities/security/index.md` |
| Portkey Gateway | MIT。最后提交 2026-05 | `PluginHandler(context, parameters, eventType)`；`default.webhook`：POST `{request, response, eventType…}`，回答 `{verdict, transformedData}` | TypeScript；webhook 任何语言 | Portkey-AI/gateway：`plugins/types.ts`、`plugins/default/webhook.ts` |
| APISIX | Apache-2.0 | Lua 插件；`ext-plugin-*`（外部进程）；`opa`；`forward-auth`；`serverless-*` | Lua 等 | apache/apisix：`apisix/plugins/` |

### 1.2 MCP 和 Agent 网关

| 项目 | 许可证 | 扩展点（准确接口） | 语言 | 来源 |
|---|---|---|---|---|
| agentgateway | Apache-2.0 | ① LLM `promptGuard` webhook：POST `/request` 和 `/response`，回答 `{"action": {body,status_code} 或 {body} 或 {reason}}`；② **ExtMcp** gRPC：`CheckRequest(McpRequest)`、`CheckResponse(McpResponse)`，可放行、改写、拒绝；③ 进程内 CEL 护栏 | 核心 Rust；①② 任何语言 | agentgateway/agentgateway：`crates/agentgateway/src/llm/policy/webhook.rs`、`crates/protos/proto/ext_mcp.proto`、`crates/agentgateway/src/mcp/guardrails/mod.rs` |
| IBM ContextForge 1.1.4（PyPI，2026-12） | Apache-2.0 | 插件框架已拆成独立的包 `cpex`（0.1.5，Apache-2.0，2026-12）。子类 `cpex.framework.Plugin`，方法 `tool_pre_invoke(payload, context)`、`tool_post_invoke`、`prompt_*`、`resource_*`、`agent_*`、HTTP 认证钩子。也支持外部插件 | Python ≥3.12（cpex ≥3.11） | IBM/mcp-context-forge：`plugins/README.md`、`docs/docs/using/plugins/index.md`、`plugins/deny_filter/deny.py` |
| Docker MCP Gateway | MIT | `--interceptor=before\|after:exec\|docker\|http:<目标>`。`before` 收到完整请求；输出不为空时，它代替真正的结果。只对 `tools/call` 生效 | Go；拦截器任何语言 | docker/mcp-gateway：`pkg/interceptors/interceptors.go`、`examples/interceptors/README.md` |
| Microsoft mcp-gateway | MIT | `IPermissionProvider.CheckAccessAsync(principal, resource, operation)`。它看资源和角色，参数中没有工具的实参 | C# | microsoft/mcp-gateway：`dotnet/Microsoft.McpGateway.Management/src/Authorization/IPermissionProvider.cs` |

### 1.3 护栏库和观测

| 项目 | 许可证 | 扩展点 | 来源 |
|---|---|---|---|
| Invariant Guardrails（`invariant-ai` 0.3.5，2025-07 发布） | Apache-2.0 | 规则语言：`raise "…" if: (a: ToolOutput) -> (b: ToolCall)`；`LocalPolicy.from_string(...).analyze(messages)`，可在本机运行。网关仓库最后提交是 2025-11 | invariantlabs-ai/invariant、invariant-gateway：`README.md` |
| LlamaFirewall 1.0.3（2025-05 发布） | MIT（PurpleLlama 根目录是 Llama 社区许可证，两者不同） | 子类 `Scanner.scan(message, past_trace) -> ScanResult`，用 `@register_llamafirewall_scanner(name)` 登记。依赖 `torch` 和 `transformers` | meta-llama/PurpleLlama：`LlamaFirewall/src/llamafirewall/` |
| NeMo Guardrails 0.25.0（2026-11） | Apache-2.0 | 自定义 action 和 Colang 流程；`rails.tool_call`、`rails.tool_result`；LangChain `GuardrailsMiddleware`。内置的工具检查只核对名称、JSON Schema 和调用编号，而且需要实验性的 IORails 引擎 | NVIDIA-NeMo/Guardrails：`docs/configure-rails/guardrail-catalog/tool-calling.mdx`、`nemoguardrails/integrations/langchain/middleware.py` |
| OpenTelemetry GenAI 约定 v0.1.0 | Apache-2.0 | 已搬到独立仓库。状态仍是 Development。有 `gen_ai.execute_tool` 和 MCP client/server span | open-telemetry/semantic-conventions-genai：`README.md`、`CHANGELOG.md`、`model/mcp/spans.yaml` |

### 1.4 谁在用

- Higress 的采用者名单（自愿登记）：蚂蚁数科、快手、携程、唯品会写"生产环境，LLM 网关"；平安银行写"测试"。来源：`higress-group/community` 的 `ADOPTERS.md`。〔自报〕
- Higress 写明起源于阿里巴巴内部产品。来源：Higress `README.md`。〔自报〕
- LiteLLM 的 README 在"OSS Adopters"中列出 Stripe 和 Netflix。〔自报〕
- 没有找到腾讯、字节、微软内部使用上述某个开源网关的公开证据。

## 2. 安全能力：已经有什么，缺什么，什么要付费

| 项目 | 已有 | 缺少或只在付费版 |
|---|---|---|
| LiteLLM | 约 60 种护栏接入。`tool_policy`：按工具设 trusted / untrusted / blocked，对话中有不可信的工具结果时，拒绝要求可信输入的工具。`mcp_security`：只允许已登记的 MCP Server | 密钥检测、LLM Guard、Llama Guard 等回调在 `enterprise/`。请求级的护栏动态参数需要付费（`_validate_premium_user`）。`tool_policy` 只看**工具名**，不看实参，没有 R 等级和审批 |
| Higress | `ai-security-guard`（调用阿里云内容安全，要阿里云账号）；`ai-data-masking`（本地脱敏，可还原）；`qwen3guard`（自建模型） | `ai-security-guard` 的内容和攻击阈值默认是 `max`，敏感数据默认是 `S4`，文档写明这两个值**只检测，不拦截**。`checkRequest`、`checkResponse` 默认 `false`。`qwen3guard` 写明失败时放行。没有找到按工具调用裁决的插件 |
| new-api | `request-filter`（关键词、正则）、`request-redact`、`content-moderation` | `v1.d.ts` 写明 `reply` 不读工具调用："tool calls … pass unread"。`request-filter` 会把请求历史中的工具参数当作普通文字匹配，但不理解命令的目标，而且那时工具可能已经运行。没有找到会话信任等级 |
| one-api | 额度、令牌、渠道 | 没有找到内容检查，更新已停滞 |
| Kong | 开源仓库有 `ai-prompt-guard`：正则，允许和拒绝各最多 10 条，可检查的请求正文上限默认 8 KB | 官方文档的元数据把下列插件标为 `ai_gateway_enterprise`：语义提示护栏、语义回答护栏、PII 清洗、自定义护栏、MCP 代理、MCP OAuth2、Azure / AWS / Lakera 护栏、高级限流。来源：`Kong/developer.konghq.com` 的 `app/_kong_plugins/*/index.md` |
| Agent Router（Envoy） | JWT、OIDC、mTLS、CEL 授权 MCP 方法 | 没有找到自带的内容护栏和污点跟踪 |
| Portkey | 约 20 家护栏接入；webhook | webhook 超时默认 3 秒。`verdict` 是整次通过或不通过 |
| APISIX | `ai-prompt-guard`、阿里云和 AWS 内容审核、Lakera | 默认只查最后一条 user 消息。不认识的协议默认 `fail_mode: skip`（跳过）。阿里云插件的 `check_response` 默认 `false` |
| agentgateway | 正则、内置 PII、Bedrock / Azure / Model Armor、MCP 授权（CEL、AuthZEN）、流式分窗检查 | LLM webhook 的消息只有 `role` 和文字 `content`，看不到工具调用。没有找到会话信任等级的实现 |
| ContextForge | 约 40 个插件：PII、密钥、SQL、URL 信誉、OPA、Cedar、限流 | cpex 有"只增不减"的安全标签模型，但插件目录中没有找到用它做 T × R 裁决的插件。样例配置中多数插件是 `disabled` |
| Docker MCP Gateway | 镜像签名校验、密钥拦截（默认开）、隔离容器、资源上限 | 裁决要自己写拦截器。拦截器不处理 `tools/list`，所以不能在这里核对工具描述 |
| Microsoft mcp-gateway | 角色授权、生命周期 | 不看实参和返回内容 |
| Invariant / LlamaFirewall | 数据流规则；注入分类、代码扫描、对齐检查 | PyPI 版本停在 2025 年。新项目依赖它有维护风险 |
| OpenTelemetry | 工具和 MCP 的字段 | 我检索了 `model/` 的全部内容：安全相关的只有 AWS Bedrock 护栏编号。没有通用的"护栏裁决"或"策略裁决"字段 |

### 我实际运行过的四件事〔实测〕

环境：`litellm[proxy]==1.115.1` 和 `cpex==0.1.5`，来自 PyPI。上游和护栏都是本机假服务。

1. **Generic Guardrail API 能收到工具调用**。`input_type=response` 时，请求体中有 `tool_calls`、`model`、用户和密钥编号。
2. **默认的流式设置拦不住工具调用**。完整的 `vercel --prod` 已经到达客户端，之后才出现错误帧。加上 `streaming_buffer_until_moderated: true` 后，客户端只得到 400。缺点：文字也不再实时显示。
3. **我们的 `litellm_adss.py` 在 1.115.1 上仍然有效**（`/v1/chat/completions`，流式和非流式）：文字照常显示，工具调用换成说明。这比通用接口的体验好。仓库的测试只用替身，写明核对过的版本是 1.113.0。
4. **约 20 行的 cpex 插件可以直接用 `gate.Engine`**：先 `mail.send` 放行；读了 T4 网页后，同一个 `mail.send` 被 `T4 × R2` 拒绝；不在白名单的工具被拒绝。

另外，会话编号默认传不过来：LiteLLM 把不在白名单的请求头换成 `[present]`。要用 `extra_headers` 列出 `x-session-id` 等。

## 3. 差距表

| 能力 | 谁有 | 我们的组件 | 做到多少（引用自己的局限） | MVP 值得做吗 | 能离线测试的最小版本 |
|---|---|---|---|---|---|
| 护栏服务直接接入多种网关 | LiteLLM、agentgateway、Portkey 都定义了外部护栏的格式 | K08 | 部分。`guard serve` 只有自己的 `/v1/check` 格式。K08 前提是"由 K06、K07 或应用执行返回的结果" | **是**。引擎已有，只写格式转换 | 三种格式的样本请求 → 期望的回答 |
| 在 LiteLLM 查注入、密钥、个人信息 | LiteLLM 各护栏 | K08 | **没有接上**。插件只做意图判断，不调用 `guard` | **是**，与上一行一起做 | 同上，再用真实的 LiteLLM 跑一次 |
| 开源 MCP 网关中的 T × R 和污点 | LiteLLM `tool_policy` 有简化版 | K07 | 引擎有，只能在自己的网关中使用。局限："只约束经过它的调用" | **是** | cpex `PluginManager` + 两个假工具 |
| 护栏配置是否真的会拦截 | 没有找到开源的同类检查 | K29 | **没有**。含 `fail_open`、`fail_on_error: false`、`default_on: false` 的配置，K29 对护栏没有任何发现〔实测〕。局限："只认识三种网关" | **是**。成本最低 | 好、坏两组 YAML |
| 接入 new-api 的对话记录 | new-api `report` 钩子 | K06（`gwlog`） | 没有。`intent import/serve` 以 LiteLLM 为样例 | **是**，但只能记录，不能事前拦截 | Node 直接调用 `report()`，再把输出交给 `gwlog.parse` |
| Docker 拦截器 | Docker MCP Gateway | K07 | 没有 | 以后。`before` 的输入中没有找到会话编号，只能做无状态裁决 | 标准输入给 JSON，检查标准输出 |
| ExtMcp gRPC 服务 | agentgateway | K07、K04 | 没有 | 以后。能力最完整，但要加 gRPC 依赖，真实测试要二进制文件 | 用 `ext_mcp.proto` 在进程内测试 |
| Higress / APISIX / Kong 原生插件 | 各自的生态 | — | 没有 | 否。要写 Go、Rust 或 Lua，还要真实网关验证。先只查配置 | — |
| 更多注入检测模型 | LlamaFirewall、NeMo、qwen3guard | K08 | 局限："找不到没有攻击用语的注入"；红队漏过 15 / 32 | 否（本题范围内）。这是接入模型，不是缺产品 | — |
| 遥测字段 | OTel GenAI | K16 | 部分。`siem otel` 没有 MCP 字段；裁决用 `adss.*` 自定义字段 | 小改 | 对照约定的字段清单 |

## 4. 排序后的附加件

### 第 1 名　LiteLLM（同时适用 agentgateway、Portkey）：`content-protection guard serve` 增加各家的护栏格式

- 做什么：同一个服务增加三个入口。LiteLLM：`/beta/litellm_basic_guardrail_api`，回答 `NONE` / `BLOCKED` / `GUARDRAIL_INTERVENED`。agentgateway：`/request`、`/response`。Portkey：一个 webhook 地址。
- 复用：`guard.check` 查文字；`intent.check_calls` 查 `tool_calls`（只有 LiteLLM 会发送）。
- 价值：LiteLLM 用户只改 YAML，不用放 Python 文件。K08 第一次能接到别人的网关上。
- 测试：离线用三种样本。真实包：`litellm[proxy]` 来自 PyPI，已证明可行。Portkey 可以从 npm 安装 `@portkey-ai/gateway`（没有试）。
- 必须写明：LiteLLM 要设 `streaming_buffer_until_moderated: true`；会话要设 `extra_headers`；agentgateway 只能查文字。需要文字实时显示时，继续用 `litellm_adss.py`。
- 分歧点：通用接口拦截后返回 400，不是友好的说明。所以它**补充**现有插件，不代替。

### 第 2 名　IBM ContextForge：`adss_cpex` 插件，把 T × R 矩阵、污点、审批和 Kill Switch 带进 MCP 网关

- 接口：`tool_pre_invoke` → `Engine.decide`；`tool_post_invoke` → `clean_result` + `Engine.observe`。
- 价值：ContextForge 有很多内容过滤器和 OPA、Cedar，但没有找到按会话降级的裁决。这是我们真正不同的地方。
- 测试：只装 `cpex` 就能离线运行，已证明可行。不需要启动整个网关。
- 要先解决：
  - 会话编号。cpex 的 `GlobalContext` 没有会话字段。要从请求头取；取不到时按用户合并，并写明会误拦。
  - 状态。`Engine` 的信任等级在内存中，多进程不共享。
  - 工具名。要核对真实网关中的命名方式，再对应到策略。
  - 完整的 ContextForge 没有试过。

### 第 3 名　K29 `configuration-checks model-gateway`：检查"护栏会不会真的拦截"

- 这不是给某个项目写插件，而是把第 2 节的发现变成规则。工作量最小，可以最先做。
- LiteLLM：`unreachable_fallback: fail_open`；`fail_on_error: false`；没有 `default_on: true`；`post_call` 没有 `streaming_buffer_until_moderated: true`；只有 `pre_call`，不查回答；护栏地址是 http 且不在本机。
- Higress：`ai-security-guard` 的阈值是默认的 `max` / `S4`；`checkRequest`、`checkResponse` 没有打开；`ext-auth` 的 `failure_mode_allow: true`。
- APISIX：`fail_mode: skip`；`check_response: false`。agentgateway：护栏的失败模式为放行。
- 测试：好、坏两组 YAML，完全离线。每条规则都有上文的源文件作依据。
- 注意误报：有的企业有意选择"出错放行"。所以定为 MEDIUM，说明后果，不直接拒绝。

### 第 4 名　new-api：`adss-report` 单文件 JS 插件，把完整对话送到 `content-protection intent serve`

- 接口：`export function report(ctx, record)`，用 `utils.fetch` 发送。`record` 有用户、令牌、请求和回答（前 1 MiB）。
- 价值：补上 new-api 的 `reply` 钩子看不到工具调用的问题。K33 和意图时间线可以直接使用。
- 限制：事后记录，不能拦截。`ingress` 可以在**下一轮**拒绝，但那时工具可能已经运行。
- 测试：用 Node 调用插件函数，`fetch` 用替身；再用 `gwlog` 解析。真实的 new-api 要 Go 构建或镜像，没有试。
- 许可证：new-api 是 AGPL-3.0。插件放在我们仓库、独立编写，不复制它的代码。是否构成衍生作品要由法务判断。
- 隐私：发送的是全部对话。启用前先告知员工（USE-17）。

### 第 5 名　agentgateway：ExtMcp 策略服务

- 能力最完整：能看 `tools/list`（核对工具哈希）和 `tools/call`（矩阵裁决），还能改写返回内容。复用 `check_pins`、`Engine`、`clean_result`。
- 排在后面的原因：要新增 gRPC 依赖；真实测试要二进制文件；协议仍在改动（proto 注释写 `extMcp.<key>`，源代码写 `mcpGuardrails.<key>`）。
- 如果只想要一个小东西，先做 Docker 拦截器：一个 `exec` 脚本，读标准输入，拒绝时输出 `CallToolResult`。

### 不建议做

- 给 LiteLLM 再写一个注入或 PII 护栏：已有约 60 种接入。
- 给 LiteLLM 写"可信 / 不可信工具"：`tool_policy` 已经有。我们只有实参升级、R 等级和审批是新增的。
- 基于 Invariant 或 LlamaFirewall 开发：PyPI 版本停在 2025 年。
- 给 one-api 写补丁：2025-02 以后没有新提交。

建议顺序：先做第 3 名（最小），再做第 1 名，然后第 2 名。排名按价值，不按工作量。

## 5. 没有找到 / 没有验证

- 没有找到腾讯、字节、微软内部使用这些开源网关的公开证据。
- 没有找到开源工具专门检查"网关护栏是否会放行"。只查了本文列出的项目，不是全面搜索。
- "没有找到"的插件和功能，依据是目录名、README 和部分源代码，没有读完全部代码。
- 没有运行：Higress、new-api、Kong、APISIX、Agent Router、Portkey、agentgateway、Docker 和微软的网关、完整的 ContextForge。
- 没有验证：我们的插件在 1.115.1 上处理 `/v1/messages` 和 `/v1/responses`；LiteLLM 的 `pre_mcp_call` 模式能否通过通用接口使用；Docker 拦截器的请求中有没有会话编号；ContextForge 是否已经核对工具描述的变化。
- 一次 `/v1/messages` 实验失败，原因可能是假上游没有实现对应接口，不能说明 LiteLLM 有问题。
- Kong 的付费范围取自官方文档的元数据，没有核对合同和价格。
- 提交号：litellm `4f4e55d`，higress `6bfed3c`，new-api `9f90e33`，one-api `8df4a26`，kong `f545024`，envoyproxy/ai-gateway `446f203`，agentgateway `86fef7a`，portkey `669825c`，apisix `5ca06b2`，mcp-context-forge `336b7f3`，docker/mcp-gateway `4b5180c`，microsoft/mcp-gateway `45fd404`，invariant `2340fe2`，PurpleLlama `d382f68`，NeMo Guardrails `7b101d4`，semantic-conventions-genai `56cac97`。
- 实验文件只在本次会话的临时目录中，没有保存。
