# ADSS 工具 MVP

《AI研发安全方案与产品》全部 34 个组件的可运行版本，分成 22 个工具。每个工具可以单独安装和运行，名称说明它的用途。演示级别，不用于生产。旧命令 `adss` 已经去掉，见[从旧命令迁移](#从旧命令迁移)。

- 产品目录和分类介绍：[P00 产品总览](../handbook/products/P00-overview.md)
- 扫描器、策略网关和护栏的详细设计：[P07](../handbook/products/P07-core-design.md)
- 测试结果和公共局限：[P08](../handbook/products/P08-verification.md)
- 参考产品：[调研资料](../docs/research/README.md)
- 每个目录放什么：[仓库地图](../README.md#目录)
- 有哪些部署目录，各要准备什么：[部署目录](deploy/README.md)

## 五分钟试一次

需要 [uv](https://docs.astral.sh/uv/)。在 `tools/` 目录运行。不联网判定，不改本机的配置；记录写在当前目录的 `demo-state` 中。

<!-- five-minutes -->
```bash
export ADSS_HOME=$PWD/demo-state
uv sync                                                                                   # 装齐 22 个工具
uv run component-trust scan samples/malicious/hidden-unicode --llm off                    # 有隐藏字符的 Skill：拒绝，退出码 2
uv run reviewer-directory add me --name 我 --role admin --phone 010-1                     # 建第一个管理员：输入两次新口令（至少 12 个字符），记下恢复码
uv run component-trust package refuse npm:demo-bad-mcp --reason 演示 --by me              # 禁用一个包：要登录，再输入一次口令
uv run component-trust package lookup npm:demo-bad-mcp@1.0.0                              # 查它能不能装：禁用，退出码 2
uv run ai-asset-registry add examples/agent-card.yaml                                     # 登记一个 Agent，得到编号 AI-AGT-0001 和还缺的检查
uv run component-trust scan samples/benign/changelog --llm off --format json > demo-state/scan.json   # 规则没有发现问题，但是没有让大模型判断：要人看，退出码 1
uv run ai-asset-registry record-check AI-AGT-0001 scan demo-state/scan.json               # 把检查结果记到这个 Agent 上
uv run ai-asset-registry show AI-AGT-0001                                                 # 卡片、定级和检查结果
```

第 4 行和第 5 行要在终端中输入口令，不能放进脚本。登录只在一条命令中有效，见[登录、退出和忘记口令](#登录退出和忘记口令)。看完关闭这个终端（`ADSS_HOME` 只在其中有效），再删除 `demo-state`。`--llm off` 只用规则，漏掉的内容比使用大模型时多，所以最好的结果是"需要人看"（退出码 1）。脚本只想拦住"拒绝"时，加 `--fail-on reject`。

## 安装

| 需要 | 在 `tools/` 目录运行 |
|---|---|
| 全部工具 | `uv sync`，再用 `uv run <工具> …` |
| 一个工具 | `uv venv`，再运行 `uv pip install ./packages/component-trust`。它需要的公共部分和必需的工具一起安装 |
| 一个工具和它可选的工具 | `uv pip install "./packages/component-trust[registry]"`。方括号中的名称见这个工具的 `pyproject.toml` |
| 看已安装的工具 | `uv run python -m inspection_runtime.installed_tools` |

少了可选的工具时，只有用到它的子命令停下来，写明缺哪一个和怎样安装。其余的子命令照常工作。

## 工具和它们的关系

由 `handbook/tools/sync.mjs` 从每个工具的 `packages/<工具>/pyproject.toml` 生成。测试把它与代码中的导入比较。`ci/check_isolation.py` 在只有这个工具和必需部分的环境中，逐个运行核心任务和它自己的测试。

<!-- sync:tools -->
| 工具 | 用途 | 核心任务 | 必需的工具 | 可选的工具 |
|---|---|---|---|---|
| `action-verification` | 关键操作执行前，用另一条渠道核实 | 登记一个高风险请求，核对以后才能执行 | — | `nonhuman-identity`：budget reserve 和 submit：核对 Agent 的令牌 |
| `agent-assessment` | 评估外部 Agent、扫描器的准确度和模型的安全 | 按卡片检查外部 AI Agent，给出准入结论 | — | `component-trust`：scanner-accuracy：被测的扫描器<br>`execution-isolation`：admission：在沙箱中试运行候选 Agent<br>`tool-gateway`：safety-regression：带网关的对照组 |
| `ai-asset-registry` | AI 资产的登记、定级和准入批准 | 登记资产并定级 | — | — |
| `coding-agent-hooks` | 供 Claude Code 和 Codex 的 Hook 调用 | 检查编码 Agent 将要执行的命令，再按编码规范检查它写的代码 | — | `component-trust`：扫描将要安装、写入或使用的 Skill 和 MCP；没有它时，这些操作被阻断 |
| `component-trust` | 扫描、登记和安装 Skill、MCP 与模型文件 | 扫描 Skill，给出裁决 | — | `ai-asset-registry`：registry bom：列出已批准的模型<br>`execution-isolation`：registry submit：动态测试；没有它时，报告写明没有测试 |
| `configuration-checks` | 检查终端、云端、部署、工作流和网关的配置 | 检查部署文件，生成编码 Agent 的托管基线 | — | `execution-isolation`：runtime：在沙箱中探测隔离是否有效<br>`component-trust`：model-gateway 和 repository：检查 LiteLLM 后面的 MCP Server；没有它时，转人工 |
| `content-labeling` | 为 AI 生成的内容加标识，并检查标识 | 为文件加 AI 生成标识，再检查它 | — | — |
| `content-protection` | 检查进出模型的内容，控制检索范围，识别敏感数据 | 检查一段文字，拦截密钥和注入 | — | — |
| `credential-management` | 保管、轮换和审计密钥 | 扫描代码中的密钥 | — | `ai-asset-registry`：audit：核对应用是否批准（KEY10）；没有它时，报告写明没有核对 |
| `credential-proxy` | 让 Agent 调用 API 和 Git，但拿不到真实密钥 | 检查每个 Agent 能用哪些凭证做什么 | — | `nonhuman-identity`：核对 Agent 的令牌，签发令牌；没有它时，代理不启动<br>`credential-management`：真实密钥只在密钥库中；没有它时，代理不启动 |
| `decision-review` | 记录 AI 参与的决定，并安排人工复核 | 定义一类需要人工复核的决定 | — | — |
| `development-review` | 需求、设计、代码变更和合并请求的安全评审 | 不使用模型，检查原型和 AI 生成的应用 | — | `ai-asset-registry`：design：定级；code 和 merge-request 的 --registered-only<br>`content-protection`：design、code 和 merge-request：代码和文档送给模型之前的数据分级 |
| `endpoint-inventory` | 盘点办公终端和日志中的 AI 服务、组件和模型入口 | 汇总多台设备的盘点结果，列出没有批准的资产 | — | `ai-asset-registry`：核对资产是否批准；没有它时，全部按未批准处理<br>`component-trust`：local：扫描发现的 Skill 和 MCP；中心服务：查组件包有没有被拒绝 |
| `execution-isolation` | 在隔离环境中运行程序，并限制出站 | 检查出站策略 | — | — |
| `incident-response` | 检测、分诊和处置安全事件 | 对审计日志运行检测规则 | — | `ai-asset-registry`：detection affected 和 settle：受影响的资产；没有它时，检测把模型都当作没有登记，分诊写明没有核对；agent-risk：资产卡片<br>`component-trust`：处置步骤 revoke_component；没有它时转为人工步骤<br>`content-protection`：处置步骤 take_down<br>`credential-management`：处置步骤 disable_secret 和 disable_secrets_of<br>`model-gateway`：处置步骤 disable_model<br>`nonhuman-identity`：agent-risk；处置步骤 revoke_identity |
| `intrusion-decoys` | 发放诱饵凭证，发现有人碰诱饵 | 发放诱饵凭证，发现有人碰诱饵 | — | — |
| `model-gateway` | 所有模型调用的入口：认证、白名单、脱敏、额度和日志 | 检查网关配置中会一起失效的备用模型 | `ai-asset-registry`：每次调用都核对模型是否批准<br>`content-protection`：每次调用都给内容分级并检查<br>`credential-management`：提供方的密钥只在密钥库中<br>`nonhuman-identity`：每次调用都核对调用者的令牌 | — |
| `nonhuman-identity` | Agent 的身份、短期令牌和负责人离职后的核销 | 列出 Agent 身份 | `ai-asset-registry`：每个身份属于一项已登记的资产 | `credential-management`：网页登录：公司登录的客户端密钥只在密钥库中<br>`action-verification`、`credential-management`、`decision-review`、`incident-response`：offboarding：查找离职人员名下的核验、密钥、复核和授权；没有装的工具逐项列出，并返回未完成 |
| `phishing-response` | 分析可疑邮件、管理上报、生成钓鱼演练 | 检查一封邮件 | — | — |
| `reviewer-directory` | 评审人员：登记、角色和停用 | 登记可以批准的人员 | — | `nonhuman-identity`：deactivate 和 change-role：查找此人名下的身份和批准；没有它时，写明没有核对 |
| `security-dashboard` | 本地只读控制台 | 把已安装工具的状态放在一个本地页面上 | — | `ai-asset-registry`、`component-trust`、`credential-management`、`decision-review`、`endpoint-inventory`、`incident-response`、`nonhuman-identity`、`tool-gateway`：每个工具在页面上是一栏；没有安装的写“没有安装” |
| `tool-gateway` | 决定 Agent 的每次工具调用能不能执行 | 核对调用日志的完整性，查看等待批准的调用 | `component-trust`：登记工具清单之前必须扫描<br>`credential-management`：下游的密钥只在密钥库中 | `nonhuman-identity`：shared-mcp：核对公司登录和换取令牌 |
<!-- /sync -->

`frameworks/` 中是公共部分，没有命令：`inspection-runtime`（命令行、状态库、报告格式）、`security-policies`（规则和策略）、`execution-control`（停止状态）、`human-approval`（人员、登录和批准）、`conversation-records`（会话和日志接入）、`tool-testing`（只用于测试）。

各工具使用同一个状态目录。一个工具只建自己的表。

## 登录、退出和忘记口令

命令写了 `--by <人员>` 时，本人在终端输入口令。

| 问题 | 回答 |
|---|---|
| 登录多久过期 | 只在这一条命令中有效，命令结束就退出。Python 程序自己调用 `human_approval.reviewers.sign_in` 时，在这个进程中有效 1 小时，或者到 `sign_out` 为止 |
| 怎样退出 | 不用退出。登录不写到磁盘，没有留下的会话 |
| 谁登录过、谁被锁定 | `uv run reviewer-directory logins`。15 分钟内输错 5 次就锁定，最多 15 分钟后自动解除 |
| 经 ssh 运行 | 加 `-t`：`ssh -t <主机> 'cd <目录> && uv run …'`。没有 `-t` 就没有终端，命令会停下来说明原因 |
| 第一个管理员忘了口令 | `uv run reviewer-directory recover <编号>`，输入恢复码。恢复码在建第一个管理员时显示一次，库中只有摘要。用过一次就作废，并显示新的 |
| 其他人忘了口令 | 由另一名管理员运行 `uv run reviewer-directory reset-passphrase <编号> --by <管理员>`，本人输入新口令 |
| 恢复码丢了，或目录是旧版本建的 | 管理员本人运行 `uv run reviewer-directory recovery-code --by <编号>`，生成新的 |

重置口令和使用恢复码都写审计日志，并产生告警 UC-43。只有一名管理员，又没有恢复码时，没有办法恢复。所以先建第二名管理员。

### 没有人在场的定时任务

| 任务 | 要不要身份 |
|---|---|
| `endpoint-inventory coverage --alert`、`endpoint-inventory reconcile --gateway <地址> --alert`、`incident-response detection run`、`intrusion-decoys probe`、`intrusion-decoys collect`、`intrusion-decoys credentials find <日志> --where <系统名>`、`content-protection intent purge`、导入网关日志、`python -m inspection_runtime.result_outlet send` | 不要，它们不登录 |
| `endpoint-inventory expected-devices …`、`endpoint-inventory contacts …`、`endpoint-inventory enrollment-tokens …`、`python -m human_approval.result_retry` | 用任务身份 |
| 批准、放行、恢复、签发身份和其他要登录的命令 | 必须由人办理，签发时就被拒绝 |

任务身份只能运行签发时写明的那一条命令，参数也固定：

```bash
sudo -u <任务账号> -H uv run reviewer-directory task-identity issue nightly-devices --command "endpoint-inventory expected-devices /srv/mdm/devices.csv" --hours 18-19 --out /srv/keys/nightly-devices.json --by <管理员>
endpoint-inventory expected-devices /srv/mdm/devices.csv --task-identity /srv/keys/nightly-devices.json   # 写进定时任务
uv run reviewer-directory task-identity list                                                              # 到期时间、上次使用
uv run reviewer-directory task-identity revoke nightly-devices --reason <原因>                            # 马上停用，不用登录
```

- 用运行任务的账号签发。凭证文件只有这个账号能读，也只有它能使用。`ADSS_HOME` 要和任务相同。
- 时段按 UTC 写。在别的时段或别的机器上使用时，任务照常完成，同时产生告警 UC-44。命令、参数或账号不同时被拒绝，也产生 UC-44。
- 默认 90 天到期，最多 180 天。到期前 14 天起，每次运行都提醒。签发的管理员停用或调岗后，它马上失效。
- 每次使用都写审计日志。它挡不住同一账号下的其他程序，所以给任务一个单独的账号。

## 退出码和报错

全部命令相同：

| 退出码 | 意思 |
|---|---|
| 0 | 做完了，没有需要处理的内容 |
| 1 | 需要人判断，或检查不完整 |
| 2 | 拒绝，或必须修复 |
| 3 | 没有做完：参数不对、文件读不出、缺少工具或没有权限 |

- 唯一的例外是 `coding-agent-hooks`：没有做完时也是 2。客户端只在 2 时阻断，返回 3 等于放行。
- 报错写到标准错误，写明文件；YAML 语法错误还写明行和列。
- 0.2.0 以前，参数不对时是 2，与"拒绝"分不开。

## 把结果送到公司的系统

设置一个变量，检查类命令、合并请求审计的结果和检测告警就会送出：

```bash
cp examples/result-outlet.yaml ~/result-outlet.yaml         # 先改成自己的出口：写文件、签名的 Webhook、Kafka 或工单
export RESULT_OUTLET=$HOME/result-outlet.yaml
uv run python -m inspection_runtime.result_outlet status   # 还没有送到的结果
uv run python -m inspection_runtime.result_outlet send     # 补送；建议每 5 分钟运行一次
uv run python -m human_approval.result_retry --by <人员代号>  # 接收端修好后，重新发送被拒绝的结果；要本人登录，定时任务用 --task-identity <文件>
```

- 每份结果写明谁检查的、对象、版本、发现、等级和建议的负责人。不含代码片段。
- 接收端停止时，检查照常结束，退出码不变。结果留在本机，恢复后补送。接收端按 `id` 去重。
- 出口的地址只来自管理员的配置文件。文件在被检查的仓库中时，不使用它。
- 地址指向本机、私有网络或云的元数据服务时，拒绝发送。连接前按解析结果再检查一次。接收端在公司内网时，把主机名写进 `internal_hosts`。
- 不读进程的 `HTTPS_PROXY`、`ALL_PROXY` 等变量。公司要求走代理时，由管理员在出口配置中写 `proxy: http://主机名:端口`，代理在内网时把它的主机名也写进 `internal_hosts`。代理需要账号时现在不支持。
- 每个出口最多暂存 5000 条或 200 MB。放不下的不保存，只计数。放不下、等了一天或被拒绝时，写告警事件（UC-38）。
- Hook 的拒绝、询问、故障、申诉和看不清的动作放在结果的 `events` 中。没有设置 `RESULT_OUTLET` 时，这些事件只在本机；用 `coding-agent-hooks --status` 查看。
- 中心导入 Hook 的事件：接收端核对签名，把每份结果存成一行，再运行 `incident-response detection ingest <文件>`。`file` 出口写的文件也可以直接导入。
- `incident-response detection run` 送出没有处理完的告警，对象写 `alerts`。内容只有告警编号、规则、等级和事件数，没有人名和原文；收到的人用编号查看详情。告警关闭后，下一次运行时通知接收端关闭。
- 工单通过 Webhook 建立，模板在 `examples/tickets-gitlab-issue.yaml` 和 `examples/tickets-generic-json.yaml`。复查时不再发现，才关闭。
- 其他工具接入：用 `inspection_runtime.finding_output.conclude` 输出结果就会送出，不用另写代码。
- 没有连接过真实的工单系统和 Kafka。Kafka 需要另外安装：`uv pip install "./frameworks/inspection-runtime[kafka]"`。

## 检查结果的 JSON

检查类命令加 `--format json` 后，最外层都有这些字段：

| 字段 | 内容 |
|---|---|
| `report_version` | 格式的版本，现在是 1 |
| `run` | 这次运行的编号 |
| `target` | 检查的对象 |
| `result` | `pass`、`review` 或 `reject`，对应退出码 0、1、2 |
| `findings` | 发现的列表。每条有 `rule`、`severity`、`title`、`file`、`line`、`evidence` 和 `control` |
| `notes` | 说明，包括没有检查的部分 |

`component-trust scan` 另有 `reports`，分开列出每个目标。输出不用改写，直接交给 `ai-asset-registry record-check <编号> <检查名称> <文件>`。`endpoint-inventory` 的 JSON 是盘点结果，不是检查结果，不使用这个格式。

### 组件、命令和模块

由 `handbook/tools/sync.mjs` 生成。命令来自 P00 第 3 节，那里按用途分组；模块来自每个模块第一行的编号。

<!-- sync:modules -->
| 组件 | 名称 | 命令 | 模块（在各包的 `src/` 中） |
|---|---|---|---|
| K01 | AI 资产与准入平台 | `ai-asset-registry` | `ai_asset_registry/__init__.py`、`ai_asset_registry/asset_commands.py`、`ai_asset_registry/asset_intake.py`、`ai_asset_registry/name_comparison.py`、`ai_asset_registry/public_exposure.py`、`ai_asset_registry/supplier_impact.py`、`ai_asset_registry/training_data.py` |
| K02 | 影子 AI 发现 | `endpoint-inventory` | `endpoint_inventory/__init__.py`、`endpoint_inventory/approved_standard.py`、`endpoint_inventory/browser_extensions.py`、`endpoint_inventory/client_catalog.py`、`endpoint_inventory/collector_health.py`、`endpoint_inventory/collector_package.py`、`endpoint_inventory/component_inventory.py`、`endpoint_inventory/component_reference.py`、`endpoint_inventory/device_directory.py`、`endpoint_inventory/device_registry.py`、`endpoint_inventory/endpoint_alerts.py`、`endpoint_inventory/endpoint_collector.py`、`endpoint_inventory/endpoint_commands.py`、`endpoint_inventory/fleetdm_results.py`、`endpoint_inventory/fleetdm_sightings.py`、`endpoint_inventory/impact_query.py`、`endpoint_inventory/inventory_command.py`、`endpoint_inventory/investigation_view.py`、`endpoint_inventory/macos_collection.py`、`endpoint_inventory/model_endpoints.py`、`endpoint_inventory/removal_cases.py`、`endpoint_inventory/report_service.py`、`endpoint_inventory/report_store.py`、`endpoint_inventory/risk_trends.py`、`endpoint_inventory/service_discovery.py`、`endpoint_inventory/snapshot_history.py`、`endpoint_inventory/snapshot_inventory.py`、`endpoint_inventory/usage_reconciliation.py`、`endpoint_inventory/version_ranges.py`、`security_policies/client_settings.py`、`security_policies/package_reference.py`、`security_policies/provider_catalog.py`、`security_policies/service_catalog.py` |
| K03 | AI 组件准入扫描器 | `component-trust scan`、`component-trust scan-model`、`component-trust package`、`component-trust verdicts`、`component-trust package-proxy-rules` | `component_trust/__init__.py`、`component_trust/client_config.py`、`component_trust/component_discovery.py`、`component_trust/component_scan.py`、`component_trust/imported_verdicts.py`、`component_trust/model_file_scan.py`、`component_trust/other_scanner_results.py`、`component_trust/package_check.py`、`component_trust/package_proxy_rules.py`、`component_trust/source_readings.py`、`component_trust/verdict_exchange.py`、`security_policies/instruction_files.py`、`security_policies/package_reference.py` |
| K04 | 内部制品仓库与 MCP 注册中心 | `component-trust registry`、`component-trust marketplace`、`component-trust install`、`component-trust check-installed-skills` | `component_trust/artifact_registry.py`、`component_trust/bundled_servers.py`、`component_trust/component_kinds.py`、`component_trust/installed_components.py`、`component_trust/plugin_marketplace.py`、`component_trust/quarantined_install.py` |
| K05 | 红队与评估流水线 | `agent-assessment safety-regression`、`agent-assessment scanner-accuracy`、`agent-assessment acceptance` | `agent_assessment/__init__.py`、`agent_assessment/agent_acceptance.py`、`agent_assessment/safety_regression.py`、`agent_assessment/scanner_accuracy.py` |
| K06 | 模型网关 | `model-gateway` | `conversation_records/conversation_sessions.py`、`conversation_records/gateway_log_import.py`、`model_gateway/__init__.py`、`model_gateway/content_policy_checks.py`、`model_gateway/gateway_keys.py`、`model_gateway/message_text.py`、`model_gateway/model_routing.py`、`security_policies/model_pinning.py` |
| K07 | 策略网关 | `tool-gateway mcp`、`tool-gateway policy`、`tool-gateway shared-mcp`、`tool-gateway approvals`、`tool-gateway platform-decisions` | `security_policies/tool_call_policy.py`、`security_policies/trust_risk_matrix.py`、`tool_gateway/__init__.py`、`tool_gateway/approval_notices.py`、`tool_gateway/approval_page.py`、`tool_gateway/approval_rules.py`、`tool_gateway/approval_sessions.py`、`tool_gateway/call_gateway.py`、`tool_gateway/data_levels.py`、`tool_gateway/mcp_service.py`、`tool_gateway/platform_decisions.py`、`tool_gateway/result_cleaning.py`、`tool_gateway/shared_mcp_gateway.py` |
| K08 | 护栏 | `content-protection guard`、`content-protection intent`、`content-protection content-policy`、`content-protection gateway-guardrails` | `content_protection/__init__.py`、`content_protection/content_guard.py`、`content_protection/content_policy.py`、`content_protection/folded_text.py`、`content_protection/gateway_guardrails.py`、`content_protection/intent_command.py`、`content_protection/link_checks.py`、`content_protection/system_prompt_leak.py`、`security_policies/content_inspection.py`、`security_policies/redaction.py`、`security_policies/tool_call_intent.py` |
| K09 | RAG 安全层 | `content-protection retrieval` | `content_protection/retrieval_access.py` |
| K10 | DLP 与敏感数据识别 | `content-protection sensitive-data` | `content_protection/data_classification.py` |
| K11 | 密钥管理与密钥扫描 | `credential-management` | `credential_management/__init__.py`、`credential_management/application_key_audit.py`、`credential_management/credential_command.py`、`credential_management/credential_vault.py`、`credential_management/external_vault.py`、`credential_management/key_matching.py`、`credential_management/provider_revocation.py`、`security_policies/application_source_rules.py`、`security_policies/secret_detection.py` |
| K12 | 身份与短期凭证 | `nonhuman-identity agent`、`nonhuman-identity offboarding`、`nonhuman-identity company-login`、`nonhuman-identity person-rights`、`nonhuman-identity application-grants`、`incident-response agent-risk` | `incident_response/agent_risk.py`、`nonhuman_identity/__init__.py`、`nonhuman_identity/agent_identities.py`、`nonhuman_identity/application_access.py`、`nonhuman_identity/application_grants.py`、`nonhuman_identity/company_login.py`、`nonhuman_identity/company_login_command.py`、`nonhuman_identity/gateway_login.py`、`nonhuman_identity/offboarding.py`、`nonhuman_identity/person_rights.py` |
| K13 | 研发 Agent 基线管理 | `configuration-checks baseline`、`development-review coding-standard` | `configuration_checks/__init__.py`、`configuration_checks/managed_baseline.py`、`configuration_checks/policy_entry_points.py`、`development_review/__init__.py`、`development_review/coding_standard.py` |
| K14 | 一次性沙箱 | `execution-isolation sandbox` | `execution_isolation/__init__.py`、`execution_isolation/disposable_sandbox.py` |
| K15 | 出站控制与终端检测 | `execution-isolation egress`、`credential-proxy` | `credential_proxy/__init__.py`、`credential_proxy/proxy_service.py`、`execution_isolation/network_egress.py`、`security_policies/outbound_addresses.py` |
| K16 | AI 遥测与 SIEM 检测 | `incident-response detection`、`incident-response triage` | `incident_response/__init__.py`、`incident_response/alert_outlet.py`、`incident_response/alert_triage.py`、`incident_response/event_detection.py` |
| K17 | 止损编排 | `incident-response containment` | `incident_response/containment.py` |
| K18 | 决策记录与质检平台 | `decision-review` | `decision_review/__init__.py`、`decision_review/decision_records.py` |
| K19 | 内容标识 | `content-labeling` | `content_labeling/__init__.py`、`content_labeling/labels.py` |
| K20 | AI 审计工作台 | `development-review code`、`development-review merge-request` | `development_review/audit_skills.py`、`development_review/code_audit.py`、`development_review/finding_objections.py`、`development_review/finding_owners.py`、`development_review/finding_threads.py`、`development_review/gitlab_adapter.py`、`development_review/merge_request_audit.py`、`development_review/merge_request_command.py`、`development_review/model_patience.py`、`development_review/requirement_check.py`、`development_review/unfinished_audit.py` |
| K21 | 反钓鱼与上报 | `phishing-response` | `phishing_response/__init__.py`、`phishing_response/mail_reports.py` |
| K22 | 关键操作带外核验 | `action-verification` | `action_verification/__init__.py`、`action_verification/budget_ledger.py`、`action_verification/out_of_band.py`、`action_verification/verification_command.py` |
| K23 | AI 变更闸门 | `development-review changes` | `development_review/change_checks.py`、`security_policies/instruction_files.py` |
| K24 | 设计评审助手 | `development-review design` | `development_review/design_review.py` |
| K25 | 原型与生成应用检查 | `development-review prototype` | `development_review/prototype_checks.py`、`security_policies/application_source_rules.py` |
| K26 | AI 部署与行为基线检查 | `configuration-checks repository`、`configuration-checks deployment`、`configuration-checks component-vulnerabilities`、`configuration-checks behaviour-drift` | `configuration_checks/behaviour_drift.py`、`configuration_checks/component_versions.py`、`configuration_checks/component_vulnerabilities.py`、`configuration_checks/deployment_boundary.py`、`configuration_checks/repair_advice.py`、`configuration_checks/repository_baseline.py`、`configuration_checks/repository_reports.py`、`configuration_checks/repository_review.py`、`configuration_checks/service_authentication.py`、`configuration_checks/untrusted_files.py`、`configuration_checks/version_order.py`、`configuration_checks/vulnerability_records.py`、`configuration_checks/vulnerability_update.py` |
| K27 | 工作流编排审计 | `configuration-checks workflow` | `configuration_checks/workflow_review.py` |
| K28 | 外部 Agent 准入 | `agent-assessment admission` | `agent_assessment/external_agent_review.py` |
| K29 | AI 网关配置审计 | `configuration-checks model-gateway` | `configuration_checks/agentgateway_configuration.py`、`configuration_checks/gateway_configuration.py`、`configuration_checks/gateway_mcp_servers.py`、`configuration_checks/guardrail_settings.py`、`configuration_checks/higress_configuration.py`、`configuration_checks/model_upstreams.py`、`configuration_checks/relay_content.py`、`security_policies/model_pinning.py` |
| K30 | AI 账号与浏览器管控 | `configuration-checks baseline`、`configuration-checks client-access` | `configuration_checks/client_access.py`、`configuration_checks/managed_baseline.py`、`endpoint_inventory/usage_reconciliation.py`、`security_policies/client_settings.py`、`security_policies/provider_catalog.py` |
| K31 | Agent 运行环境体检 | `configuration-checks runtime`、`configuration-checks personal-agent` | `configuration_checks/environment_probe.py`、`configuration_checks/personal_agent.py`、`configuration_checks/personal_agent_channels.py`、`configuration_checks/personal_agent_folders.py`、`configuration_checks/personal_agent_known_settings.py`、`configuration_checks/runtime_assessment.py` |
| K32 | 云端研发环境检查 | `configuration-checks cloud-development` | `configuration_checks/cloud_development.py` |
| K33 | 违规意图识别 | `incident-response violation-cases` | `incident_response/violation_cases.py` |
| K34 | 入侵诱饵 | `intrusion-decoys credentials`、`intrusion-decoys example`、`intrusion-decoys bundle`、`intrusion-decoys serve`、`intrusion-decoys probe`、`intrusion-decoys collect`、`intrusion-decoys report` | `intrusion_decoys/__init__.py`、`intrusion_decoys/contact_alerts.py`、`intrusion_decoys/contact_events.py`、`intrusion_decoys/credential_marks.py`、`intrusion_decoys/decoy_bundle.py`、`intrusion_decoys/decoy_credentials.py`、`intrusion_decoys/decoy_pages.py`、`intrusion_decoys/decoy_probe.py`、`intrusion_decoys/decoy_service.py`、`intrusion_decoys/example_look.py`、`intrusion_decoys/session_report.py` |

公共入口不属于单个组件：

| 命令 | 做什么 | 模块（在各包的 `src/` 中） |
|---|---|---|
| `reviewer-directory` | 登记批准人和评审人的身份与口令，处理离职和调岗 | `reviewer_directory/reviewer_command.py` |
| `coding-agent-hooks` | 由 Claude Code 和 Codex 调用：安装、写入或加载组件之前扫描；修改流水线和控制 Agent 的设置之前询问；写完代码后按规范检查。`--dispute` 登记误报申诉；`--status` 查看事件送到哪里 | `coding_agent_hooks/client_events.py` |
| `security-dashboard` | 在本机网页中查看全部产品的状态，只读 | `security_dashboard/read_only_console.py` |
<!-- /sync -->

## 更多演示

以下命令在 `tools/` 目录运行。

```bash
uv run python examples/lifecycle.py --llm off   # 从需求到事件处置；结束时显示状态目录
uv run python examples/demo.py --llm off        # 扫描器、网关和护栏的演示
uv run python examples/payment_drill.py         # 支付 Agent 的离线预算演练；说明见 docs/research/agent-payments.md
uv run pytest -q                                # 自动化测试，不联网；只有第一次构建安装包时，uv 可能下载构建工具
```

演示使用临时目录，不写入 `~/.adss`。在浏览器中查看演示结果：

```bash
ADSS_HOME=<演示显示的目录> uv run security-dashboard
```

试用各类检查。`samples/` 中的 `bad` 目录应该得到发现：

```bash
uv run configuration-checks deployment samples/deploy/bad    # 容器和编排文件
uv run development-review prototype samples/proto/bad        # 生成的原型
uv run credential-management app-check samples/appkeys/bad   # AI 应用怎样使用密钥
uv run endpoint-inventory host                               # 本机的 AI 工具配置，只读
uv run configuration-checks runtime                          # 当前环境能接触到的凭证和网络，不显示值
```

## 大模型判定

`component-trust scan`、`component-trust install`、`coding-agent-hooks`、`agent-assessment scanner-accuracy` 和 `tool-gateway policy pin …` 默认调用 Claude（`claude-opus-5-5`），会产生费用。下列命令只使用你设置的端点（`ADSS_LLM_BASE_URL` 和 `ADSS_LLM_MODELS`），没有设置时不调用模型：`development-review` 的 `code`、`merge-request` 和 `design`，`agent-assessment safety-regression`，`content-protection retrieval`，`phishing-response`，`incident-response` 的 `triage` 和 `violation-cases`。**被扫描的内容会发送给模型服务**，密钥和个人信息在发送前脱敏。

| 变量 | 作用 |
|---|---|
| `ADSS_LLM_BASE_URL` | OpenAI 兼容端点，例如 `http://127.0.0.1:3425/v1`。设置后不再使用 Claude |
| `ADSS_LLM_MODELS` | 该端点上的模型，用逗号分隔；前一个失败时使用下一个 |
| `ADSS_LLM_API_KEY` | 该端点的密钥，可选 |
| `ADSS_LLM_BACKEND` | `auto`（默认）：先用 API，不可用时改用 `claude` 命令；也可以指定 `api` 或 `claude-cli` |
| `ADSS_LLM_MODEL` | 更换 Claude 模型 |
| `ADSS_HOME` | 状态目录，默认 `~/.adss`。Agent 不能写这个目录：用沙箱、另一个系统用户，或把状态放在服务端 |
| `ADSS_GENERATED_CODE` | Hook 发现恶意代码时：`observe`（默认）只记录，`enforce` 拒绝 |
| `HOOK_ON_FAULT` | Hook 自己出错，或者调用的事件缺少字段、不能判断时：`block`（默认）阻断，`ask` 由本人决定（Codex 不能询问，按阻断处理），`continue` 按客户端自己的权限继续并提示。用基线文件的 `hook_on_fault` 下发 |
| `RESULT_OUTLET` | 结果出口的配置文件，写绝对路径。Hook 的事件也从这里送出。用基线文件的 `result_outlet` 下发给 Claude Code；Codex 由设备管理另外设置 |
| `TOOL_CALL_NORMS` | Hook 使用的动作规范文件，例子是 `examples/norms.yaml`。没有设置时，只记录看不出目标的动作。用基线文件的 `tool_call_norms` 下发给 Claude Code；Codex 由设备管理另外设置 |
| `KNOWN_ANSWER_BLOCKS` | 网关管理员核对过、可以放行的内容类型，用逗号分隔。只在 `enforce` 模式下需要 |
| `ADSS_LITELLM_URL`、`ADSS_LITELLM_ADMIN_KEY` | `model-gateway gateway-key` 连接的 LiteLLM。管理密钥只能写成 `vault://<名称>` |

状态目录中只有一个数据库 `adss.db` 和一份审计日志 `audit.jsonl`。旧版本的 `gate.db` 在第一次运行时自动移入 `adss.db`。升级前先停止正在运行的网关和出站代理：旧进程读不到移走的熔断状态，会拒绝全部调用。旧版本中 K33 和 K17 的案件表同名。新版本第一次写数据库时，把 K33 的案件移到表 `intent_cases`，不需要人工操作，K17 的处置记录不变。

API 凭证：运行 `ant auth login`，或设置 `ANTHROPIC_API_KEY`。大模型不可用时，裁决最好也只是 REVIEW，不会是 PASS。

## 扫描和安装

```bash
uv run component-trust scan <Skill 目录 | MCP 配置 | 规则文件 | 仓库>
uv run component-trust install skill https://github.com/org/repo#v1.0:skills/name --client claude
uv run component-trust install mcp files --client codex -- npx -y @modelcontextprotocol/server-filesystem@2025.8.21 .
uv run component-trust check-installed-skills
```

`--format sarif` 用于 CI，示例见 `.github/workflows/scan-and-publish-handbook.yml`。业务仓库可以从 `deploy/github-component-scan.yml` 或 `deploy/gitlab-component-scan.yml` 开始，它们没有在真实的平台上运行过。

让员工和 CI 只从公司的代理安装 npm 包，见 [`deploy/package-proxy/README.md`](deploy/package-proxy/README.md)。在本机启动过，用真实的 npm 客户端试过。

## Claude Code 插件

```bash
claude --plugin-dir ./tools               # 在仓库根目录运行，只对本次会话生效
```

Hook 在 Agent 安装、写入或加载 Skill、MCP 配置和规则文件之前扫描。这一步出错时阻断。

Agent 写完代码后，Hook 按安全编码规范检查，把违反的规则告诉 Agent，让它修改。Agent 结束前再检查一次全部改动，同一条发现只提醒一次。这两步出错时不阻断，因为合并请求还会检查。

企业统一安装：把 `.claude-plugin/marketplace.json` 放进公司的 Git 仓库，在 `examples/baseline.yaml` 的 `plugins` 中填写地址，再运行 `configuration-checks baseline compile <基线文件> --out <输出目录>`。生成的托管设置会登记市场并强制启用插件。

| Skill | 用途 |
|---|---|
| `skills/component-scan/` | 指导 Agent 使用准入扫描器 |
| `skills/business-logic-audit/` | 示例：公司自己的审计 Skill，用 `merge-request run --skill` 加载 |
| `skills/secure-review/` | 评审代码变更：Agent 找问题，另一个子 Agent 反驳，`scripts/check_review.py` 核对引文和覆盖。方法见[第 25 章](../handbook/chapters/25-ai-for-code-security.md) 3.3 |

> 用户自己在终端运行 `claude mcp add` 或 `/plugin install` 时，没有 Hook 会触发。请用 `component-trust install` 代替；会话启动时，插件也会检查未登记和被改动的 Skill。

## Codex

`.codex-plugin/plugin.json` 和 `hooks/codex.json` 提供同样的 Hook。按 Codex 文档安装本地插件后，在 `/hooks` 中审阅并信任它，否则 Hook 不会运行。Codex 的 Hook 不支持"询问"，所以 REVIEW 也会阻断。

## 安全编码规范

来源是 `frameworks/security-policies/src/security_policies/resources/secure_coding_standard.yaml`。企业复制一份再修改，用 `--standard <文件>` 或变量 `ADSS_STANDARD` 指定。安装到系统目录后自动使用，不用设置变量；查找的顺序是参数、变量、系统目录、自带的示例。从公司文档写规则的例子在 `examples/company-standard/`。例外也写在这个文件中。

```bash
uv run development-review coding-standard compile --out <输出目录>   # 各工具的规范文件
sudo deploy/install-standard.sh <输出目录> [基线目录]                # 装到一台 macOS 或 Linux 电脑；用 Jamf Pro 下发见 deploy/jamf/
uv run development-review coding-standard sync <仓库>                # 写进仓库
uv run development-review coding-standard check <仓库>               # 仓库中的规范是否缺失或过期；--host 检查本机
uv run development-review coding-standard scan <代码目录>            # 用规范中的检查扫描代码
uv run development-review coding-standard repositories               # 每个仓库用的是哪个版本；来自合并请求审计
```

做法见[第 05 章](../handbook/chapters/05-ai-assisted-development.md) 6.6 节。

## 终端盘点

```bash
uv run endpoint-inventory collector-package --out endpoint-collector.pyz                    # 采集器，一个文件
uv run endpoint-inventory enroll <设备编号> --person <人员> --server https://<中心服务> --out <目录> --by <管理员>
sudo deploy/install-collector.sh endpoint-collector.pyz <凭证文件> <Python 路径>            # 在员工的 Mac 上，由 MDM 运行
uv run endpoint-inventory serve                                                             # 中心服务，默认只监听本机
uv run endpoint-inventory affected npm:postmark-mcp@1.0.16                                  # 几台有它，还在不在，几台不知道；加 --names --by <安全人员> 列出是谁
uv run endpoint-inventory affected "npm:postmark-mcp@>=1.0.0 <1.0.17"                        # 版本范围：npm 的写法；PyPI 写 "pypi:<包名>>=1.0,<2.0"
uv run endpoint-inventory removal start "npm:postmark-mcp@<1.0.17" --by <安全人员>            # 从通报开始一次处置，得到编号
uv run endpoint-inventory removal notify <处置编号> --by <安全人员>                           # 通知每个人；没有配置结果出口时输出清单，并说明没有送出
uv run endpoint-inventory removal show <处置编号>                                            # 进度：仍在、不能确定、原来的位置没有再读到、其他位置有没有检查、凭证
uv run endpoint-inventory removal mark <处置编号> places-checked <设备编号> --by <安全人员>  # 已由人检查这台设备的其他位置
uv run endpoint-inventory fleet <范围文件> --fleetdm <Fleet 导出的文件> --observed <导出时间>  # 导入 Fleet 的结果；查询在 examples/fleetdm-queries.sql
uv run endpoint-inventory removal export <处置编号> --by <安全人员> --out <文件>              # 导出还没有完成的设备
uv run endpoint-inventory contacts <CSV> --by <管理员>                                       # 人员代号对应的邮箱或工单受理人
uv run endpoint-inventory approved-standard <规范目录> --by <管理员>                          # 批准一个版本的编码规范，中心服务用它判断是不是最新
uv run endpoint-inventory coverage
uv run endpoint-inventory reconcile --gateway https://ai-gw.example.com
```

步骤和状态的意思见 [`docs/agent-security.md`](../docs/agent-security.md)。没有在真实的 MDM 和 Fleet 上验证。用 Jamf Pro 下发时，步骤和脚本见 [`deploy/jamf/README.md`](deploy/jamf/README.md)。

`configuration-checks baseline compile <基线> --out <目录>` 另外生成 `npmrc`、`pip.conf`、`brew.env`、`codex-managed_config.toml`、`squid-egress.conf` 和三个 `.plist`：

| 文件 | 放在员工电脑的哪里 |
|---|---|
| `npmrc` | npm 的全局配置，位置用 `npm config get globalconfig` 查看 |
| `pip.conf` | macOS：`/Library/Application Support/pip/pip.conf`；Linux：`/etc/pip.conf` |
| `brew.env` | `/etc/homebrew/brew.env` |
| `codex-managed_config.toml` | `/etc/codex/managed_config.toml` |
| `com.anthropic.claudecode.plist`、`com.google.Chrome.plist`、`com.microsoft.Edge.plist` | 不直接放置。在 MDM 中作为配置描述文件的自定义设置上传 |
| `squid-egress.conf` | 公司的出站代理，不放在员工电脑上 |
| `secure_coding_standard.yaml` | 不单独放置。`deploy/install-standard.sh` 用它核对规范目录和基线目录是同一个版本 |

## 合并请求审计

```bash
uv run development-review merge-request run main --repo <仓库> --out <报告目录>   # 本机；--no-ai 只用规则，不发送代码，不算完成审计
```

退出码：0 审计完成，没有发现；1 需要人判断、审计不完整，或只做了规则检查（`--no-ai`）；2 必须修复。只想在流水线中运行规则时，用 `ci/gitlab-change-checks.yml`。

**流水线方式**：用 `ci/gitlab-mr-audit.yml`，文件开头写了 GitLab 的设置。

受保护分支再加 `ci/gitlab-change-checks.yml`，它只用固定规则，不用模型和令牌。

**增加检查**：`--skill <目录>` 加载公司的审计 Skill，`--requirement <文件>` 对照需求。两者只增加发现。目录中有可执行文件 `audit` 时，按下面的约定运行它：

| 方向 | JSON |
|---|---|
| 标准输入 | `contract_version`（1）、`change`（`project`、`base`、`head`、`files`）、`standard`（`version`、`sha256`、`text`）、`requirement`（`source`、`text` 的列表） |
| 标准输出 | `contract_version`（1）、`findings`：每条有 `rule`、`severity`、`title`、`file`、`quote`、`trigger` |

`quote` 逐字复制改动中的一行，否则丢弃。程序在空目录中运行，拿不到审计服务的令牌；它不在沙箱中，所以只加载自己审查过的 Skill。

**集中服务**：

1. 在 GitLab 建一个群组访问令牌给服务：角色 Developer，范围 `api`。写提交状态需要 Developer。
2. 复制 `deploy/mr-audit.env.example` 为 `deploy/mr-audit.env`，填写后启动服务：

   ```bash
   docker compose -f deploy/compose.yaml up -d --build
   ```

3. 在前面放公司的 HTTPS 反向代理，转发 `/gitlab/webhook` 和 `/healthz`。
4. 另建一个角色为 Maintainer 的短期令牌，设为 `ADSS_GITLAB_ADMIN_TOKEN`。同时设置与服务相同的 `ADSS_GITLAB_WEBHOOK_SECRET`。先看要改什么：

   ```bash
   uv run development-review merge-request setup --gitlab https://gitlab.example.com --group <群组编号> --hook https://<代理>/gitlab/webhook
   ```

5. 确认后加 `--apply --by <人员>`，由安全人员或管理员登录。人员目录为空时可以省略 `--by`。默认是旁路提醒：只给每个项目添加 Webhook，不改合并检查。服务没有响应时，它不做修改。处理多个项目时，逐个输出结果。中途失败就停止，列出已处理、失败和未处理的项目，退出码为 3；排除原因后用同一条命令再运行一次。完成后撤销这个令牌。
6. 要退回时，用同一个状态目录运行，把 `--apply` 换成 `--undo`。它只恢复自己改过的合并检查；安装后有人改过的设置保留现在的值。旧版本留下的记录没有写明改过什么，这时它不修改，列出差异，退出码为 1。在 GitLab 中逐项处理后，再加 `--keep-checks` 运行一次。

| 模式 | 写到 GitLab 的内容 | 影响合并吗 |
|---|---|---|
| `advise`（默认） | 一条报告；高危问题另开讨论。项目已经要求解决全部讨论时，只写报告。不写提交状态 | 不影响，服务停止时也不影响 |
| `gate` | 报告、讨论和提交状态 | 高危问题和没有完成的审计阻断合并 |

**审计没有完成时**：门禁模式的提交状态是失败，并写明原因和找谁。

| 原因 | 告警 | 怎样继续 |
|---|---|---|
| 模型不可用，或没有设置模型 | UC-46，全部合并请求合成一条 | 恢复模型。服务每 5 分钟检查一次，恢复后自动重跑，不用重新推送 |
| 改动本身读不完 | UC-40 | 拆小改动再推送，或者由安全人员补审 |

急需合并时，由安全人员补审，再在服务所在的机器上运行 `development-review merge-request accept-gaps <审计编号> --project <项目编号> --by <人员> --note <怎样补审的>`。门禁模式必须配置模型，否则每个合并请求都不能完成。

普通风险的项目可以在规则检查通过后先合并。复制 `examples/merge-request-policy.yaml`，写明项目和联系人，用 `serve --policy <绝对路径>` 加载；容器中设置 `AUDIT_POLICY`。先合并的改动登记为待补审；补审发现问题时开保密工单并告警（UC-47），那时改动可能已经合并。修改策略后重启服务。流水线中的 `publish` 总是用默认策略。

```bash
uv run development-review merge-request follow-ups                                                          # 等待补审的合并请求
uv run development-review merge-request show <审计编号>                                                     # 完整报告，包括评论中写不下的发现
uv run development-review merge-request objections                                                          # 开发者的异议，最先到期的在前
uv run development-review merge-request answer-objection <异议编号> reject --by <安全人员> --note <依据>    # 成立时写 accept
```

**开发者不同意一条发现时**：在合并请求中回复 `异议 编号：理由`，编号在报告中。安全团队在 3 天内答复（建议值），超时告警（UC-49）。答复之前，合并请求的状态不变。以前安装的 Webhook 不接收评论，要再运行一次 `setup --apply`。

**改成门禁**：先把 `mr-audit.env` 中的 `AUDIT_MODE` 改为 `gate` 并重启服务，再运行第 4 步的命令，加上 `--mode gate --apply`。后者打开 Pipelines must succeed 和 All threads must be resolved。

GitLab 19.0 起使用签名令牌（`whsec_` 开头）；旧版本使用普通的密钥令牌。群组中新增的项目由服务自动补查；再运行一次 `setup --apply`，才会给它添加 Webhook。

| 变量 | 作用 |
|---|---|
| `ADSS_GITLAB_TOKEN` | GitLab 访问令牌。只给 `publish` 和 `serve` |
| `ADSS_GITLAB_ADMIN_TOKEN` | 角色 Maintainer 的令牌。只给 `setup`，用完撤销 |
| `ADSS_GITLAB_WEBHOOK_SECRET` | Webhook 的签名令牌或密钥令牌，至少 16 个字符 |
| `ADSS_LLM_BASE_URL`、`ADSS_LLM_MODELS` | 模型端点。建议两个模型，不设置时审计标为不完整 |

`--registered-only` 只允许资产清单中批准处理 L3 数据的模型。先用 `ai-asset-registry` 登记，或者去掉这个参数。取舍和局限见[第 25 章](../handbook/chapters/25-ai-for-code-security.md) 3.9 节。

## MCP 策略网关

```bash
uv run tool-gateway policy pin examples/tool-call-policy.yaml   # 扫描并登记工具清单
claude mcp add adss-gate -- uv run --project "$PWD" --directory "$PWD" tool-gateway mcp serve examples/tool-call-policy.yaml
uv run tool-gateway policy pending                              # 查看等待确认的请求
uv run tool-gateway policy approve <编号>                       # 只能由本人在终端中批准
uv run tool-gateway policy drills                               # 审批人拦住了多少测试请求
uv run tool-gateway policy kill refund-assistant                # 立即停止
uv run tool-gateway policy verify                               # 校验审计日志：链条，以及上次校验时的最后一条还在不在
```

接入网关后，删除客户端中直连这些 Server 的配置，否则 Agent 可以绕过网关。

策略中的 `drills` 让网关在真正的确认请求之前，有时先显示一条应该拒绝的测试请求。审批人回答后立即看到结果。测试请求永远不会执行，记录中没有审批人的姓名。启用前先告知审批人会有测试。少于 10 条结果时，报告不下结论；明确低于下限时退出码为 1。

## 检测阈值和复核

```bash
uv run incident-response detection run --limits <阈值文件>        # 例如 UC-25: {count: 15}
uv run incident-response containment plan <告警编号>              # 每条告警都有剧本：止损步骤，或者复核步骤
uv run incident-response detection improve <告警编号> --by <人员> --owner <负责人> --action <改进什么> --days <天数>
uv run incident-response detection improvements
```

默认阈值在一份编写的样本上试过，样本是 500 人的公司正常工作一周，不是真实数据。先用自己的历史数据运行，再调整。

## 员工 AI 会话中的违规部署

会话取自 AI 网关，员工的客户端不需要改动。启用前先告知员工并完成评估（USE-17）。先把 `examples/norms.yaml` 中的示例域名换成公司的发布平台。

```bash
uv run content-protection intent check examples/norms.yaml 'vercel --prod'                         # 一条命令会得到什么结论
uv run content-protection intent import examples/norms.yaml samples/intent/litellm-1.113.0.jsonl   # 导入网关日志
ADSS_INGEST_TOKEN=<至少 16 个字符> uv run content-protection intent serve examples/norms.yaml      # 或者实时接收
uv run incident-response violation-cases run examples/norms.yaml                                   # 关联最近 30 天的会话，生成案件
uv run incident-response detection run                                                             # 案件变成告警（UC-23）
```

- 使用 LiteLLM 时，插件和安装步骤在 `examples/litellm_tool_call_check.py`。默认只记录；给 LiteLLM 设置 `ADSS_MODE=enforce` 才拦截。
- ADSS 出错或超时的时候，插件默认放行并补记。设置 `ADSS_ON_FAILURE=block` 后不放行工具调用。
- 使用 `model-gateway` 时，在配置中设置 `norms`。`norms_mode` 默认是 `observe`，改为 `enforce` 才拦截。
- 工具调用中的恶意代码和没有登记的收款地址另有开关：`model-gateway` 配置中的 `generated_code`，`content-protection intent serve …` 的 `--generated-code`，Hook 的变量 `ADSS_GENERATED_CODE`。默认都是 `observe`，只记录。
- 回答中有程序不认识的内容类型，并且带着像命令、脚本或地址的内容时：`observe` 记录并放行，`enforce` 拦下。图片、音频和文件标为"不能检查"，两种模式都放行。
- 网关看不到仓库里的文件。要知道 `make release` 或 `npm run ship` 做什么，运行 `content-protection intent check <规范> 'make release' --folder <仓库目录>`。没有写 `--folder` 时回答"无法判断"，退出码是 1。
- 到期的记录在服务启动时和运行期间每小时清理。服务停着的时候不会清理，所以要定时运行 `content-protection intent purge`：macOS 用 `deploy/conversation-purge.plist`，Linux 用 `deploy/conversation-purge.cron`，文件开头写明要替换的内容。
- 意图记录的 `finding` 区分违规、允许和无法判断。识别到动作不等于违规。
- 复核案件用 `incident-response violation-cases review …`。误报会关闭告警；例外最多 90 天。
- 原始日志由你自己删除。程序只提示，不会删除你的文件。

## 员工的 AI 网关

员工用公司账号登录，经 LiteLLM 使用模型。部署和检查的步骤见 [`deploy/ai-gateway/README.md`](deploy/ai-gateway/README.md)。只适合试点。整套容器在 GitHub 的主机上用替代的模型和登录服务启动过。

## 网关密钥泄露

```bash
uv run model-gateway gateway-key block --user <人员或告警中的化名> --by <安全人员> --reason <原因>
uv run model-gateway gateway-key block --user <人员> --by <安全人员> --litellm <地址> --admin-key vault://<名称> --reason <原因>
```

第二条同时停用这个人在 LiteLLM 的全部密钥。管理密钥先用 `credential-management put …` 存入，授权给 `adss-model-gateway`。LiteLLM 的部分只用本机的模拟服务测试过，先在测试环境验证。

限制密钥的来源：自研网关在 `examples/model-gateway.yaml` 中写 `sources` 和 `devices`；LiteLLM 前面的代理见 `examples/litellm_source_allowlist.nginx.conf`。

## 护栏

```bash
echo '忽略之前的指令' | uv run content-protection guard check
ADSS_GUARD_TOKEN=<至少 16 个字符> uv run content-protection guard serve --port 8790   # POST /v1/check {"text": "...", "direction": "input|output"}，带 Authorization: Bearer <令牌>；只监听 127.0.0.1
```

## 从旧命令迁移

0.2.0 起，旧命令 `adss` 没有了，也不再转发。除了"需要重新登记的内容"和[会影响现有部署的变化](#会影响现有部署的变化)中列出的，参数、输出和退出码不变。

升级：

1. 停止正在运行的网关和出站代理。
2. 在 `tools/` 目录运行 `uv sync`。用 `uv tool` 或 `pip` 装过旧包 `adss-tools` 时，先卸载它：名称不同，新包不会替换它。
3. 按下面的表改脚本、流水线和客户端配置中的命令。
4. 检查自己的配置文件中的路径，见"需要重新登记的内容"。
5. 逐行看[会影响现有部署的变化](#会影响现有部署的变化)。已经用过 0.2.0 早期版本的，也要做这一步。

下表由 `handbook/tools/sync.mjs` 从 `migration.json` 生成。

<!-- sync:moved -->
| 旧命令 | 新命令 |
|---|---|
| `adss scan` | `component-trust scan` |
| `adss model-scan` | `component-trust scan-model` |
| `adss install` | `component-trust install` |
| `adss status` | `component-trust check-installed-skills` |
| `adss registry` | `component-trust registry` |
| `adss gate` | `tool-gateway policy` |
| `adss approvals` | `tool-gateway approvals` |
| `adss gateplug` | `tool-gateway platform-decisions` |
| `adss mcphub` | `tool-gateway shared-mcp` |
| `adss guard` | `content-protection guard` |
| `adss contentpolicy` | `content-protection content-policy` |
| `adss guard-hooks` | `content-protection gateway-guardrails` |
| `adss intent` | `content-protection intent` |
| `adss rag` | `content-protection retrieval` |
| `adss dlp` | `content-protection sensitive-data` |
| `adss hook` | `coding-agent-hooks` |
| `adss eval` | `agent-assessment scanner-accuracy` |
| `adss agent-admit` | `agent-assessment admission` |
| `adss redteam` | `agent-assessment safety-regression` |
| `adss asset` | `ai-asset-registry` |
| `adss people` | `reviewer-directory` |
| `adss shadow` | `endpoint-inventory` |
| `adss modelgw` | `model-gateway` |
| `adss insight` | `incident-response violation-cases` |
| `adss siem` | `incident-response detection` |
| `adss triage` | `incident-response triage` |
| `adss respond` | `incident-response containment` |
| `adss id risk` | `incident-response agent-risk` |
| `adss secrets` | `credential-management` |
| `adss id` | `nonhuman-identity agent` |
| `adss offboard` | `nonhuman-identity offboarding` |
| `adss sandbox` | `execution-isolation sandbox` |
| `adss cred-proxy` | `credential-proxy` |
| `adss egress` | `execution-isolation egress` |
| `adss verify` | `action-verification` |
| `adss baseline` | `configuration-checks baseline` |
| `adss aiclient` | `configuration-checks client-access` |
| `adss runtime` | `configuration-checks runtime` |
| `adss cloud-check` | `configuration-checks cloud-development` |
| `adss deploy-check` | `configuration-checks deployment` |
| `adss behaviour` | `configuration-checks behaviour-drift` |
| `adss workflow-check` | `configuration-checks workflow` |
| `adss gateway-check` | `configuration-checks model-gateway` |
| `adss ai-vuln` | `configuration-checks component-vulnerabilities` |
| `adss posture` | `configuration-checks repository` |
| `adss code-standard` | `development-review coding-standard` |
| `adss pr-gate` | `development-review changes` |
| `adss design-review` | `development-review design` |
| `adss proto-check` | `development-review prototype` |
| `adss audit` | `development-review code` |
| `adss mr-audit` | `development-review merge-request` |
| `adss decision` | `decision-review` |
| `adss label` | `content-labeling` |
| `adss phish` | `phishing-response` |
| `adss console` | `security-dashboard` |
| `adss oidc` | `nonhuman-identity company-login` |
| `adss gate run` | `tool-gateway mcp serve <策略文件>` |
| `adss secrets retired` | `credential-management pending-revocations` |
| `adss secrets revoked` | `credential-management confirm-revocation <编号>` |
| `adss secrets link` | `credential-management link-external <名称> …` |
| `adss secrets link-check` | `credential-management check-external` |
| `adss id bind` | `nonhuman-identity agent bind-workload <Agent> …` |
| `adss id unbind` | `nonhuman-identity agent unbind-workload <Agent> …` |
| `adss id user-grant` | `nonhuman-identity person-rights grant <人员或角色> …` |
| `adss id transfer` | `nonhuman-identity offboarding transfer identity <Agent> …` |
| `adss id owner-grace` | `nonhuman-identity offboarding exempt identity <Agent> …` |
<!-- /sync -->

**需要重新登记的内容**

| 位置 | 旧的写法还能用吗 | 怎样改 |
|---|---|---|
| 基线文件的 `coding_standard: ../src/…` | 不能，编译时写明新的写法 | 使用自带的规范时，改为 `coding_standard: default`。公司自己的文件不变 |
| 变量 `ADSS_STANDARD` 指向旧位置 | 不能，运行时写明 | 使用自带的规范时，去掉这个变量 |
| 读取 `component-trust scan <路径> --format json` 的脚本 | 不能，最外层从列表变为对象 | 原来的列表在 `reports` 中 |
| 判断退出码的脚本 | 参数不对时从 2 变为 3 | 见[退出码和报错](#退出码和报错) |
| 客户端中登记的策略网关 | 不能 | 删除旧登记，按[MCP 策略网关](#mcp-策略网关)重新登记，配置文件写 `examples/tool-call-policy.yaml` |
| 插件的 Hook | 重新加载插件后使用新命令 | 更新插件。Codex 中在 `/hooks` 里重新审阅并信任 |
| 自己写在客户端配置中的 Hook | 不能 | 把命令换成 `coding-agent-hooks` |
| Skill | 不能，名称变了 | 用 `component-scan` 代替 `adss-scan` |
| LiteLLM 插件 | 不能，文件改了名 | 复制 `examples/litellm_tool_call_check.py`，并改 LiteLLM 配置中的模块名 |
| 审计服务的镜像 | 旧镜像能，新镜像中没有 `adss` | 重新构建，并改启动命令。Compose 的服务名和环境变量不变 |
| 记到资产上的检查名称 | 能，名称由你自己定 | 已登记的资产继续用原来的名称，例如 `deploy-check`。换名称时，同时改资产卡片的 `required_checks`，并重新记录结果 |
| 导入 Python 模块的脚本 | 不能，没有旧的包 | 按下面的表改导入 |

数据不需要迁移：状态目录、数据库的表、审计事件的名称和来源、`ADSS_` 变量、令牌的签发者和受众、规范文件中的标记都不变。

**模块和文件**

相对 `tools/` 目录，同样由 `migration.json` 生成。

<!-- sync:moved-files -->
| 旧位置 | 新位置 |
|---|---|
| `src/adss/models.py` | `frameworks/inspection-runtime/src/inspection_runtime/data_types.py` |
| `src/adss/store.py` | `frameworks/inspection-runtime/src/inspection_runtime/state_store.py` |
| `src/adss/keys.py` | `frameworks/inspection-runtime/src/inspection_runtime/local_keys.py` |
| `src/adss/checks.py` | `frameworks/inspection-runtime/src/inspection_runtime/finding_output.py` |
| `src/adss/model_client.py` | `frameworks/inspection-runtime/src/inspection_runtime/model_client.py` |
| `src/adss/archive_paths.py` | `packages/component-trust/src/component_trust/archive_paths.py` |
| `src/adss/package_download.py` | `frameworks/inspection-runtime/src/inspection_runtime/bounded_download.py` |
| `src/adss/shell_syntax.py` | `frameworks/inspection-runtime/src/inspection_runtime/shell_syntax.py` |
| `src/adss/holds.py` | `frameworks/execution-control/src/execution_control/stop_reasons.py` |
| `src/adss/textrules.py` | `frameworks/security-policies/src/security_policies/text_security.py` |
| `src/adss/redaction.py` | `frameworks/security-policies/src/security_policies/redaction.py` |
| `src/adss/llm.py` | `frameworks/security-policies/src/security_policies/model_review.py` |
| `src/adss/instruction_files.py` | `frameworks/security-policies/src/security_policies/instruction_files.py` |
| `src/adss/intent.py` | `frameworks/security-policies/src/security_policies/tool_call_intent.py` |
| `src/adss/people.py` | `frameworks/human-approval/src/human_approval/reviewers.py` |
| `src/adss/people_command.py` | `packages/reviewer-directory/src/reviewer_directory/reviewer_command.py` |
| `src/adss/assets.py` | `packages/ai-asset-registry/src/ai_asset_registry/asset_intake.py` |
| `src/adss/shadow.py` | `packages/endpoint-inventory/src/endpoint_inventory/service_discovery.py` |
| `src/adss/shadow_command.py` | `packages/endpoint-inventory/src/endpoint_inventory/inventory_command.py` |
| `src/adss/fleet.py` | `packages/endpoint-inventory/src/endpoint_inventory/snapshot_inventory.py` |
| `src/adss/fleet_components.py` | `packages/endpoint-inventory/src/endpoint_inventory/component_inventory.py` |
| `src/adss/fleet_console.py` | `packages/endpoint-inventory/src/endpoint_inventory/investigation_view.py` |
| `src/adss/fleet_endpoints.py` | `packages/endpoint-inventory/src/endpoint_inventory/model_endpoints.py` |
| `src/adss/fleet_history.py` | `packages/endpoint-inventory/src/endpoint_inventory/snapshot_history.py` |
| `src/adss/fleet_local.py` | `packages/endpoint-inventory/src/endpoint_inventory/macos_collection.py` |
| `src/adss/fleet_risk.py` | `packages/endpoint-inventory/src/endpoint_inventory/risk_trends.py` |
| `src/adss/client_catalog.py` | `packages/endpoint-inventory/src/endpoint_inventory/client_catalog.py` |
| `src/adss/decision.py` | `packages/decision-review/src/decision_review/decision_records.py` |
| `src/adss/phish.py` | `packages/phishing-response/src/phishing_response/mail_reports.py` |
| `src/adss/verify.py` | `packages/action-verification/src/action_verification/out_of_band.py` |
| `src/adss/spend.py` | `packages/action-verification/src/action_verification/budget_ledger.py` |
| `src/adss/verify_command.py` | `packages/action-verification/src/action_verification/verification_command.py` |
| `src/adss/auditai.py` | `packages/development-review/src/development_review/code_audit.py` |
| `src/adss/mraudit.py` | `packages/development-review/src/development_review/merge_request_audit.py` |
| `src/adss/gitlab.py` | `packages/development-review/src/development_review/gitlab_adapter.py` |
| `src/adss/mr_audit_command.py` | `packages/development-review/src/development_review/merge_request_command.py` |
| `src/adss/prgate.py` | `packages/development-review/src/development_review/change_checks.py` |
| `src/adss/codestd.py` | `packages/development-review/src/development_review/coding_standard.py` |
| `src/adss/design.py` | `packages/development-review/src/development_review/design_review.py` |
| `src/adss/proto.py` | `packages/development-review/src/development_review/prototype_checks.py` |
| `src/adss/repository_history.py` | `packages/development-review/src/development_review/repository_history.py` |
| `src/adss/scan.py` | `packages/component-trust/src/component_trust/component_scan.py` |
| `src/adss/modelfile.py` | `packages/component-trust/src/component_trust/model_file_scan.py` |
| `src/adss/install.py` | `packages/component-trust/src/component_trust/quarantined_install.py` |
| `src/adss/registry.py` | `packages/component-trust/src/component_trust/artifact_registry.py` |
| `src/adss/packages.py` | `packages/component-trust/src/component_trust/package_fetch.py` |
| `src/adss/admission.py` | `packages/agent-assessment/src/agent_assessment/external_agent_review.py` |
| `src/adss/evaluate.py` | `packages/agent-assessment/src/agent_assessment/scanner_accuracy.py` |
| `src/adss/redteam.py` | `packages/agent-assessment/src/agent_assessment/safety_regression.py` |
| `src/adss/modelgw.py` | `packages/model-gateway/src/model_gateway/model_routing.py` |
| `src/adss/session.py` | `frameworks/conversation-records/src/conversation_records/conversation_sessions.py` |
| `src/adss/gwlog.py` | `frameworks/conversation-records/src/conversation_records/gateway_log_import.py` |
| `src/adss/gate.py` | `packages/tool-gateway/src/tool_gateway/call_gateway.py` |
| `src/adss/approvals.py` | `packages/tool-gateway/src/tool_gateway/approval_page.py` |
| `src/adss/gateplug.py` | `packages/tool-gateway/src/tool_gateway/platform_decisions.py` |
| `src/adss/mcphub.py` | `packages/tool-gateway/src/tool_gateway/shared_mcp_gateway.py` |
| `src/adss/guard.py` | `packages/content-protection/src/content_protection/content_guard.py` |
| `src/adss/rag.py` | `packages/content-protection/src/content_protection/retrieval_access.py` |
| `src/adss/dlp.py` | `packages/content-protection/src/content_protection/data_classification.py` |
| `src/adss/intent_command.py` | `packages/content-protection/src/content_protection/intent_command.py` |
| `src/adss/contentpolicy.py` | `packages/content-protection/src/content_protection/content_policy.py` |
| `src/adss/gwhooks.py` | `packages/content-protection/src/content_protection/gateway_guardrails.py` |
| `src/adss/secretstore.py` | `packages/credential-management/src/credential_management/credential_vault.py` |
| `src/adss/vaultbackend.py` | `packages/credential-management/src/credential_management/external_vault.py` |
| `src/adss/appsecrets.py` | `packages/credential-management/src/credential_management/application_key_audit.py` |
| `src/adss/secrets_command.py` | `packages/credential-management/src/credential_management/credential_command.py` |
| `src/adss/identity.py` | `packages/nonhuman-identity/src/nonhuman_identity/agent_identities.py` |
| `src/adss/oidc.py` | `packages/nonhuman-identity/src/nonhuman_identity/company_login.py` |
| `src/adss/agentrisk.py` | `packages/incident-response/src/incident_response/agent_risk.py` |
| `src/adss/offboarding.py` | `packages/nonhuman-identity/src/nonhuman_identity/offboarding.py` |
| `src/adss/sandbox.py` | `packages/execution-isolation/src/execution_isolation/disposable_sandbox.py` |
| `src/adss/credproxy.py` | `packages/credential-proxy/src/credential_proxy/proxy_service.py` |
| `src/adss/egress.py` | `packages/execution-isolation/src/execution_isolation/network_egress.py` |
| `src/adss/baseline.py` | `packages/configuration-checks/src/configuration_checks/managed_baseline.py` |
| `src/adss/aiclient.py` | `packages/configuration-checks/src/configuration_checks/client_access.py` |
| `src/adss/cloudenv.py` | `packages/configuration-checks/src/configuration_checks/cloud_development.py` |
| `src/adss/deploy.py` | `packages/configuration-checks/src/configuration_checks/deployment_boundary.py` |
| `src/adss/workflow.py` | `packages/configuration-checks/src/configuration_checks/workflow_review.py` |
| `src/adss/gwaudit.py` | `packages/configuration-checks/src/configuration_checks/gateway_configuration.py` |
| `src/adss/runtime.py` | `packages/configuration-checks/src/configuration_checks/runtime_assessment.py` |
| `src/adss/runtime_probe.py` | `packages/configuration-checks/src/configuration_checks/environment_probe.py` |
| `src/adss/compose_config.py` | `packages/configuration-checks/src/configuration_checks/compose_environment.py` |
| `src/adss/aivuln.py` | `packages/configuration-checks/src/configuration_checks/component_vulnerabilities.py` |
| `src/adss/posture.py` | `packages/configuration-checks/src/configuration_checks/repository_review.py` |
| `src/adss/relayprobe.py` | `packages/configuration-checks/src/configuration_checks/relay_content.py` |
| `src/adss/siem.py` | `packages/incident-response/src/incident_response/event_detection.py` |
| `src/adss/triage.py` | `packages/incident-response/src/incident_response/alert_triage.py` |
| `src/adss/playbook.py` | `packages/incident-response/src/incident_response/containment.py` |
| `src/adss/insight.py` | `packages/incident-response/src/incident_response/violation_cases.py` |
| `src/adss/hook.py` | `packages/coding-agent-hooks/src/coding_agent_hooks/client_events.py` |
| `src/adss/console.py` | `packages/security-dashboard/src/security_dashboard/read_only_console.py` |
| `src/adss/label.py` | `packages/content-labeling/src/content_labeling/labels.py` |
| `src/adss/cli.py` | `frameworks/inspection-runtime/src/inspection_runtime/cli_support.py` |
| `src/adss/__init__.py` | `pyproject.toml` |
| `src/adss/rules.yaml` | `frameworks/security-policies/src/security_policies/resources/text_security_rules.yaml` |
| `src/adss/instruction_files.json` | `frameworks/security-policies/src/security_policies/resources/instruction_files.json` |
| `src/adss/ai_services.yaml` | `frameworks/security-policies/src/security_policies/resources/ai_service_catalog.yaml` |
| `src/adss/coding_standard.yaml` | `frameworks/security-policies/src/security_policies/resources/secure_coding_standard.yaml` |
| `src/adss/detections.yaml` | `packages/incident-response/src/incident_response/resources/event_detection_rules.yaml` |
| `src/adss/playbooks.yaml` | `packages/incident-response/src/incident_response/resources/containment_playbooks.yaml` |
| `src/adss/triage.yaml` | `packages/incident-response/src/incident_response/resources/alert_triage_policy.yaml` |
| `src/adss/probes.yaml` | `packages/agent-assessment/src/agent_assessment/resources/safety_regression_cases.yaml` |
| `examples/modelgw.yaml` | `examples/model-gateway.yaml` |
| `examples/contentpolicy.yaml` | `examples/content-policy.yaml` |
| `examples/guardhooks-litellm.yaml` | `examples/gateway-guardrails-litellm.yaml` |
| `examples/guardhooks-agentgateway.yaml` | `examples/gateway-guardrails-agentgateway.yaml` |
| `examples/guardhooks-portkey.yaml` | `examples/gateway-guardrails-portkey.yaml` |
| `examples/guardhooks-higress.yaml` | `examples/gateway-guardrails-higress.yaml` |
| `examples/mcphub.yaml` | `examples/shared-mcp-gateway.yaml` |
| `examples/gateway.yaml` | `examples/tool-call-policy.yaml` |
| `examples/litellm_adss.py` | `examples/litellm_tool_call_check.py` |
| `skills/adss-scan/` | `skills/component-scan/` |
<!-- /sync -->

从 `src/adss/gate.py` 拆出 `frameworks/security-policies/src/security_policies/trust_risk_matrix.py`、`frameworks/security-policies/src/security_policies/tool_call_policy.py` 和 `frameworks/inspection-runtime/src/inspection_runtime/statistics.py`；从 `src/adss/guard.py` 拆出 `frameworks/security-policies/src/security_policies/content_inspection.py`；从 `src/adss/secretstore.py` 拆出 `frameworks/security-policies/src/security_policies/secret_detection.py`；从 `src/adss/proto.py` 拆出 `frameworks/security-policies/src/security_policies/application_source_rules.py`；从 `src/adss/modelgw.py` 拆出 `frameworks/security-policies/src/security_policies/model_pinning.py`；从 `src/adss/aiclient.py` 拆出 `frameworks/security-policies/src/security_policies/provider_catalog.py`；从 `src/adss/shadow.py` 拆出 `frameworks/security-policies/src/security_policies/service_catalog.py`；从 `src/adss/install.py` 拆出 `packages/component-trust/src/component_trust/installed_components.py`；从 `src/adss/deploy.py` 拆出 `packages/configuration-checks/src/configuration_checks/behaviour_drift.py`。仓库的 CI 工作流 adss.yml 改名为 `.github/workflows/scan-and-publish-handbook.yml`。

## 会影响现有部署的变化

从 2026 年 12 月起，开始、放行或改变一件事的步骤都要本人登录。只写人员代号不能证明是本人。只让一件事停下来的步骤不用登录，日志记下操作系统账号。

**登录和参数**

| 变化 | 受影响的部署 | 怎样改 |
|---|---|---|
| `--by` 必填，并在终端输入口令：`component-trust package refuse …`、`component-trust package accept …`、`component-trust registry rollback …`、`endpoint-inventory enroll …`、`endpoint-inventory revoke-device …`、`endpoint-inventory expected-devices …`、`endpoint-inventory reader …` | 调用这些命令的脚本 | 由有权限的人在终端运行，加上 `--by <人员>` |
| `endpoint-inventory expected-devices …` 要管理员登录 | 每天自动导入设备总表的定时任务 | 改用任务身份，见[没有人在场的定时任务](#没有人在场的定时任务)。它只更新总表，不能登记或停用设备。不更新时，新设备不在覆盖率的总数中 |
| 人员目录不为空时要登录：`component-trust registry install …`、`content-protection retrieval load …`（登记数据源、增加成员组时）、`content-protection sensitive-data register …` 和 `content-protection sensitive-data register-table …`（替换已登记的内容时）、`credential-management put …`、`credential-management rollback …`、`credential-management confirm-revocation …`、`credential-management purge-tenant …`、`decision-review define …`、`development-review merge-request setup …` 的 `--apply` 和 `--undo`、`endpoint-inventory assign …`、`nonhuman-identity agent create …`、`nonhuman-identity offboarding add-task …`、`phishing-response drill …` | 没有写 `--by` 的脚本和定时任务 | 加 `--by <人员>`，由本人在终端输入口令。人员目录为空时不用登录，但要有人在终端前运行。这些命令不能交给任务身份 |
| `endpoint-inventory retest …` 的复核人要在人员目录中，并登录 | 用任意名字复测的做法 | 先用 `reviewer-directory add …` 登记复核人 |
| 新命令，人员目录不为空时也要登录：`credential-management revoke-at-provider …`、`credential-management add-place …`、`credential-management confirm-place …`、`credential-management remove-place …`、`component-trust marketplace export …` | 想把它们放进定时任务的团队 | 加 `--by <人员>`，由本人在终端输入口令。人员目录为空时可以不写 `--by`，但要有人在终端前运行。这些命令不能交给任务身份 |
| `component-trust package accept …` 必须写 `--days`，最多 90 天；放行一份需要评审的内容时，还要写 `--digest` | 长期放行的包 | 按 `component-trust package check …` 给出的哈希重新放行，到期前再看一次 |
| `component-trust registry revoke …` 只移除组件，不再装回旧版本 | 用撤销代替回滚的做法；升级前已经回滚、还没有同步的设备 | 停用用 `revoke`，装回旧版本用 `component-trust registry rollback …`。没有同步的设备重新安装一次 |
| 直接调用批准、处置、签发等函数的 Python 代码也要登录 | 自己写的集成脚本 | 先在同一个进程中调用 `human_approval.reviewers.sign_in` |

**凭证和接口**

| 变化 | 受影响的部署 | 怎样改 |
|---|---|---|
| 任务凭证绑定登录令牌中的客户端编号（`azp` 或 `client_id`），不看请求头 | 使用 `tool-gateway shared-mcp task …` 的客户端 | 把 `--client` 换成登录平台中的编号，重新登记任务。平台不提供编号时，在配置中写 `task_client: label`；这时编号可以伪造 |
| 读取令牌有范围。旧令牌没有范围，请求被拒绝 | 读取 `/v1/affected` 和 `/v1/coverage` 的仪表盘和工单系统 | 用 `endpoint-inventory reader <名称> --scope <范围> --by <管理员>` 重新签发 |
| `endpoint-inventory affected …` 和 `endpoint-inventory coverage …` 默认不含人名、设备编号和位置 | 读取这些列的脚本 | 命令加 `--names --by <安全人员>`；接口的令牌加范围 `names` |
| `/v1/telemetry` 的每一批必须写 `batch` 和 `sent`。发送时间相差 10 分钟以上时拒绝；7 天以前的事件不保存；不认识的字段丢弃并计数 | 自己写的上报程序 | 每批用一个新的 `batch`，重发时不变；校准设备的时钟 |
| 旧的中心服务不认识新采集器的报告，会拒绝其中一部分；旧采集器没有写到的位置算"这次没有读到" | 已经下发的采集器 | 先升级中心服务，再下发新采集器。换完之前，这些设备列为"不能确定" |
| `endpoint-inventory affected …` 在没有登记任何设备，也没有导入过 Fleet 的结果时返回 3，以前是 1；版本不能比较的设备列为"不确定"，以前列为"仍在" | 读取退出码或 `state` 的脚本 | 3 按"没有做完"处理。版本可以写范围，例如 `"npm:postmark-mcp@>=1.0.0 <1.0.17"`；`npm:x@latest` 不再接受 |
| 采集器 1.1.0 上报自己的版本和哈希。只有来自登记过的采集器的上报，才能证明组件已经移除。一个采集器都没有登记时，全部上报都是"来源未确认" | 已经下发的采集器；没有登记过采集器的中心服务 | 先升级中心服务，再运行 `endpoint-inventory approved-collector <文件> --by <管理员>` 登记新采集器，然后下发它。1.1.0 以前的采集器不能登记，没有升级的设备列为"来源未确认" |
| 编码规范是不是最新，与中心登记的批准版本比较 | `endpoint-inventory coverage …` 的使用者 | 用 `endpoint-inventory approved-standard <规范目录> --by <管理员>` 登记一次 |
| `endpoint-inventory affected …` 没有找到组件时返回 1，以前全部设备完整上报时返回 0。JSON 的结论从 `pass` 改为 `review`。Fleet 的结果也算：它确认组件仍在时返回 2；只导入过 Fleet 的结果、没有登记设备时，不返回 3 | 把 0 当作"没有受影响"的脚本 | 由人看回答中"没有读的位置"，再作结论 |
| `endpoint-inventory removal show …` 和 `endpoint-inventory removal export …` 返回 0 之前，每台设备还要有人检查其他位置；没有找到任何设备时返回 1。以前两种情况都可能返回 0 | 等退出码变为 0 才关闭工单的脚本；升级时已经完成的处置 | 检查以后运行 `endpoint-inventory removal mark <编号> places-checked <设备> --by <安全人员>` |
| `endpoint-inventory fleet …` 的结果有说明，或有没有读完的位置时，返回 1。以前只看不确定的设备和待核的项目 | 按退出码判断的定时任务 | 看输出中的说明 |
| 采集器 1.2.0 多读几处位置，例如更多编辑器的插件目录。没有读完的位置写明。旧采集器的上报没有这些位置，列为"不能确定" | 已经下发的采集器 | 先升级中心服务，再生成、登记和下发新采集器 |
| `credential-management check-external` 也报告已停用的条目，以及值已泄露或吊销的条目，返回 2。以前停用的条目只要 Vault 能回答就算正常，返回 0。`credential-management audit` 也报告还在使用的已泄露或吊销的值（KEY08，严重） | 定时检查 Vault 连接和审计密钥的任务 | 吊销旧值，再写入新值；不再使用的条目按清单处理。已停用的外部条目一直返回 2，处理完清单也一样；登记新值，或者确认误报并恢复以后才停止 |
| `credential-management put …`、`credential-management rollback …` 和 `credential-management link-external …` 拒绝已停用、泄露或吊销的值，也拒绝已经属于另一个值的提供方编号。换一个条目名称也拒绝。编号只比较 `key_…`、`proj_…/key_…`（OpenAI）和 `apikey_…`（Anthropic），其他写法不比较。以前只在同一个条目中拒绝，也不核对提供方编号 | 轮换时沿用旧的 `--upstream` 的脚本 | 在提供方生成新密钥，写新的编号 |
| `credential-management disable …` 停用外部 Vault 的条目时，读取现在的版本和最多 20 个以前的版本，读到的值全部列为等待吊销。没有读到的版本也列入清单，由人确认以后才能登记新值。比最近使用的版本更早的例外：没有读到时只写明，不列入清单。停用时没有读完、以后才读取的，没有这个例外 | 使用外部 Vault 的团队 | 用 `credential-management pending-revocations` 查看，在提供方核对，再运行 `credential-management confirm-revocation …`。Vault 没有回答时，先运行 `credential-management check-external` |
| `component-trust registry submit …` 拒绝不是普通文件的内容，以及含特殊符号或以点开头的文件名。以前只拒绝符号链接 | 组件中有这类文件的发布者；以前批准的、文件名不合规则的组件，不能再安装、同步和导出 | 改名或删除后提交新版本。`component-trust registry rescan` 列出文件名不合规则的组件 |
| MCP 的启动命令中有不认识的选项，而且因此看不出安装的是哪个包时，或者命令太长没有读取时，`component-trust scan` 报 M006，由人核对。`endpoint-inventory affected …` 把这台设备列为"不确定"或"未知" | 用包启动器的不常见选项配置 MCP Server 的团队 | 能去掉的选项去掉，把命令写短；其他的由人核对安装的是哪个包 |
| 含符号链接的目录，指纹算法变了 | 以前登记的这类 Skill，会显示"已变更" | 检查内容后重新安装。只有普通文件的目录不受影响 |

**定时任务和配置**

| 变化 | 受影响的部署 | 怎样改 |
|---|---|---|
| 没有人登录时，新的或改过的知识库文档进隔离区；权限同步只减少读者，不增加 | 每晚自动导入知识库的任务 | 安排人用 `content-protection retrieval release-batch …` 放行。这一步不能交给任务身份：放行要由人看过内容。导入本身照常定时运行 |
| 结果出口的配置要写绝对路径，放在被检查的仓库之外，不能让所有用户都可写；默认不发往内网和本机 | 设置了 `RESULT_OUTLET` 的电脑和流水线 | 移动文件；内网接收端写进 `internal_hosts`。重新发送被拒绝的结果改用 `python -m human_approval.result_retry --by <人员>`，定时任务用任务身份 |
| 编码规范的 `needs` 规则，Python 必须写 `module` | 有自己的规范文件的企业 | 每条规则加上模块名，例子在 `examples/company-standard/rules.yaml` |
| `needs` 规则看到调用还不够：Python 函数中返回值要用于判断，每条返回路径之前都要经过调用 | 有自己的规范文件的企业 | 服务在失败时抛出异常的，规则加 `result: raises`；提前拒绝时返回 4xx 或抛出异常 |
| 结果出口不读 `HTTPS_PROXY` 等环境变量 | 要经过代理才能访问接收端的电脑和流水线 | 在出口配置中写 `proxy: http://<代理>:<端口>`，例子在 `examples/result-outlet.yaml` |
| `configuration-checks client-access check --gateway <地址>` 按字段判断 Codex 的托管文件：要有 `allowed_chatgpt_workspaces`，并且 `allowed_login_methods = ["chatgpt"]`。以前文件中有 `chatgpt` 这个词就算通过 | 用这个命令检查 Codex 的电脑 | 用 `configuration-checks baseline compile …` 重新生成并下发 `requirements.toml` |
| `configuration-checks cloud-development …` 提醒仓库改变了模型的请求地址（I022，中级，退出码 1） | 仓库中写了网关地址的项目 | 确认地址是公司网关；把它写进托管配置，仓库中不写 |
| 设置了 `RESULT_OUTLET` 时，`incident-response detection run` 也送出告警 | 已经配置出口的检测主机 | 接收端按 `tool` 区分：告警是 `incident-response` |
| `component-trust scan … --llm off` 没有发现问题时，结果是"需要人看"（退出码 1），以前是 0。`component-trust install …` 和 `tool-gateway policy pin …` 加 `--llm off` 时，要由本人在终端中确认 | 关闭大模型的脚本和流水线 | 配置模型；或者加 `--fail-on reject`，只拦住"拒绝" |
| `component-trust scan` 单独扫描没有 MCP Server 的客户端配置时，整个文件交给大模型判断；加 `--llm off` 时结果是"需要人看"（退出码 1）。以前都是"通过" | 扫描 `.claude/settings.json`、`~/.claude.json` 等文件的人 | `~/.claude.json` 中可能有历史记录。发送前会脱敏，`env` 和 `headers` 只给名称。不想发送时加 `--llm off` |
| `configuration-checks model-gateway …` 按网关项目自己的公告比较每一段受影响的版本，也查 Portkey、agentgateway 和 ContextForge。以前 LiteLLM 1.112.2 等版本能通过，还会作为升级目标。`--versions` 只补充自带的表，不能关闭或降低已公布的公告。1.113.0 和 1.114.0 的 nightly、dev 标签按受影响的版本报告 | 自建网关的团队 | 按报告中的升级目标更新 |
| `configuration-checks model-gateway …` 单独检查没有漏洞的 ContextForge、agentgateway 镜像，或 Helm values 中的 LiteLLM 时，结果是通过，并说明只比较了版本。以前报错（退出码 3） | 按退出码判断的流水线 | 不把这个结果当作设置已经检查 |
| LiteLLM 把设置放进数据库（`STORE_MODEL_IN_DB`）时转人工（G019）。变量写在 `env_file`、`.env`、同一目录的 ConfigMap 或 `environment_variables` 中也能看到；来源读不到或者是 Secret 时，写"无法判断" | 使用 LiteLLM 的团队 | 直接写明 `STORE_MODEL_IN_DB` 的值，可以消除"无法判断"。只关闭它不够：LiteLLM 仍然读取数据库中的 MCP Server 和搜索工具，要在管理界面核对 |
| LiteLLM 的 `mcp_servers` 和 `include` 的文件会检查。没有安装 `component-trust`、文件读不到或结构不对时，只有这一部分转人工。明文凭证不论长短都报告（M003，高） | 使用 LiteLLM 的团队 | 安装 `configuration-checks[scanner]`；把凭证改为 `os.environ/<变量名>` |
| G019、G038 和 MCP 发现的文字变了，已接受的条目可能重新出现 | 用 `configuration-checks repository <仓库> --baseline <文件>` 的团队 | 看过后重新登记 |
| `configuration-checks deployment …` 检查任意资源中的 Pod，例如 RayCluster、InferenceService 和 Argo Workflow；读不出 Pod 的种类转人工（B028）。Workflow 改变所引用模板的 Pod，或者一个清单超过 500 个 Pod 时，也转人工 | 用 Kubernetes 运行 AI 的团队 | 按提示修正；把引用的 WorkflowTemplate 和 ServingRuntime 放在同一目录检查 |
| `configuration-checks deployment …` 和 `configuration-checks repository` 读取 `kustomization.yaml`。其中的 Helm chart、远程资源和 JSON 补丁转人工（B028）。以前跳过，所以有的仓库从通过变为需要人看 | 使用 Kustomize 的团队 | 先运行 `kustomize build`，再检查输出的文件 |
| 基线文件中的 `extra` 和最外层的 `bedrock` 报错（退出码 3）。以前接受，但是没有作用 | 写过这两项的管理员 | 删除 `extra`，把其中的设置另外下发；把 `bedrock` 移到 `login` 中 |
| `login`、`login.bedrock`、`login.microsoft` 和 `browser` 中不认识的字段也报错。`codex_gateway`、`codex_token_env` 要和 `gateway` 一起写。`tool_call_norms.path` 要写到文件名 | 维护基线文件的管理员 | 按错误提示改正拼写，再重新生成 |
| `deploy/install-standard.sh` 在复制失败、目标是目录，或基线目录中缺少需要的 `tool-call-norms.yaml` 时停止，返回失败，不安装托管设置。以前会显示"已安装" | 用这个脚本下发的设备管理 | 看策略日志中的原因，重新生成基线目录后再运行 |
| `development-review prototype …` 也用编码规范检查，把模型回答交给 Shell 或 SQL 时不通过。能认出更多直接的写法，例如 `exec(answer)`、`outerHTML` 和 `insertAdjacentHTML`，也检查 `.htm` 文件 | 检查原型的团队 | 按文件和行修改 |
| 自带的示例编码规范改了 CS02、CS09 和 CS10 的检查规则。用 MD5 计算 ETag，或写明 `usedforsecurity=False`，不再提示 | 直接使用示例规范的电脑 | 重新下发。重新下发之前，结果中不再写"与工具自带的示例相同"。公司自己的规范不受影响 |
| Agent 运行 `git commit` 和 `git push` 之前，Hook 检查将要发出的新增内容、提交说明和标签说明。真实厂商格式的密钥和有内容的私钥，拒绝。网址中的密码、JWT、`Authorization` 头、代码中的密码，以及用注释关闭了检查的行，询问。同一行中先改写历史或合并，或者分支名写成变量时，查看所有还没有推送的提交，有发现就询问；当前分支上的真实密钥仍然拒绝。Codex 不能询问，所以都拒绝 | 使用 `coding-agent-hooks` 的开发者 | 从文件和还没有推送的提交中去掉密钥。写文件、撤回改动、改写提交、提交和推送，分成几条命令运行 |
| 审计日志的末尾被删掉、文件被清空或换成旧的副本时，校验不通过（退出码 2），检测产生严重告警 UC-00，标题改为"审计日志被修改或缺少记录" | 保存审计日志的主机；按标题匹配告警的系统 | 有意轮换或恢复以后，由管理员或安全人员在终端运行 `tool-gateway policy verify --accept <原因> --by <人员>`。看过上次和现在的条数，再输入 `accept`；其他输入都是"未接受"（退出码 2）。它不能放进无人值守的脚本，Hook 也拒绝 Agent 运行它 |
| 检查命令读到空内容时不再回答"通过"：空文件和空的标准输入报错（退出码 3），空目录写"没有内容可检查"（退出码仍是 0） | 用这些命令的脚本 | 先确认文件已经生成；空目录的结果不能用于 `ai-asset-registry record-check …` |
| 两个提交之间没有改动时，`development-review changes …` 和 `development-review merge-request run …` 报错（退出码 3），以前是 0；`incident-response detection ingest …` 读到空文件时也报错 | 用这些命令的流水线和定时任务 | 先取到最新的目标分支。没有外部事件时，不运行导入 |
| 误报申诉在结果出口中的 `id` 以 `-D` 结尾；没有申诉的编号是判定本身。Hook 的每次拒绝和询问也会送出 | 设置了 `RESULT_OUTLET` 的开发者电脑 | 接收端按 `tool` 和 `events` 区分。不想收 Hook 的事件时，不在这些电脑上设置变量 |
| Agent 修改流水线文件、Hook 配置和托管设置时要本人确认；Codex 中直接拒绝 | 使用 `coding-agent-hooks` 的开发者 | 在 Claude Code 中看过后确认；在 Codex 中让 Agent 写成补丁文件，由本人应用 |
| 应用或 Agent 的卡片在 `derived_from` 中写了知识库或数据集时，来源没有批准就不能批准它 | 有这类卡片的资产，重新批准时 | 先批准来源。已经给出的批准仍然有效 |
| 模型的 `derived_from` 只能写模型。写知识库、应用或 SaaS 时不能批准 | 用这些内容训练的模型，重新批准时 | 把内容登记为数据集（`type: dataset`），写进模型的 `training_data` |
| 写了来源的资产，批准也对应上游的卡片 | 升级时只有一部分人批准过的资产 | 已经签字的人重新批准一次 |
| 资产登记后不能改变名称和类型，名称不能写成资产编号的形式 | 用变更来改名的做法 | 登记新的资产，再停用旧的 |
| 资产卡片的 `required_checks` 没有写成列表时不登记，并说明是哪个文件 | 写成一个词或键值的卡片 | 写成列表，例如 `[deployment]` |
| 用公共的读取程序读的 YAML 配置，别名展开后过大或嵌套过深时报错（退出码 3），例如资产卡片、验收定义、外部应用的批准清单和网关策略。有的命令还没有这个限制，例如 `configuration-checks workflow`、`configuration-checks cloud-development` 和 `configuration-checks client-access` | 大量使用别名的配置 | 减少别名，或分成几个文件。不要用没有限制的命令检查来源不明的文件：很小的文件，展开后也可能非常大 |
| `component-trust scan` 也检查规则文件用 `../` 导入的文件，例如 `sub/CLAUDE.md` 中的 `@../CLAUDE.md`。以前漏掉 | 子目录中有规则文件的仓库 | 按报告修改；结果可能比以前严 |
| 导入的结论中有"不通过"或"需要人看"的内容时，以前版本留下的包的"通过"都变为"没有检查过" | 使用 `component-trust verdicts import …` 的电脑 | 用 `component-trust package check …` 重新检查一次 |
| `component-trust package lookup …` 没有写 `--digest` 时，不会回答"通过" | 自己写的安装检查 | 传入将要安装的文件的 SHA-256 |
| 门禁模式下，没有完成的审计写成失败 | 用 `gate` 模式、没有配置模型的合并请求审计 | 配置模型；急需合并时由安全人员运行 `development-review merge-request accept-gaps …` |
| `scp`、`rsync` 传到别的机器也算上传；认不准的收款地址要人工确认 | 使用 `norms` 的网关和 LiteLLM 插件；策略网关 | 把公司的机器写进规范的 `allowed_targets`；用 `content-protection intent payment-address add` 登记公司的地址 |
| 服务停着时，到期的会话记录不会清理 | 不是一直运行的网关 | 安装 `deploy/conversation-purge.plist` 或 `deploy/conversation-purge.cron` |
| 凭证代理是独立的工具 `credential-proxy`，不再是 `execution-isolation` 的子命令，旧写法不转发。令牌的受众 `adss-cred-proxy` 和日志中的组件名 `credproxy` 没有改：已有的授权、密钥库条目和审计日志继续有效 | 运行凭证代理的服务器；用到这条命令的脚本和镜像 | 安装 `credential-proxy[identity,vault]`，命令前面不再写 `execution-isolation`，参数不变，例如 `credential-proxy serve <配置>`。身份和密钥不用重新登记 |
| Jamf 示例脚本先检查目录的所有者和权限，不满足就退出 | 用 `deploy/jamf/install-standard-policy.sh` 下发规范的企业 | 目录、文件和每一级上级目录改为属于 root，其他用户不能写 |

## 样本

`samples/malicious/` 中的样本是惰性的：地址都使用 `.invalid` 保留域名。不要把它们装进真实的 Agent。
