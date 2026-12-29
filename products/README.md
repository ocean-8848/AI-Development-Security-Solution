# ADSS 工具 MVP

《AI研发安全方案与产品》全部 34 个组件的可运行版本，分成 22 个工具。每个工具可以单独安装和运行，名称说明它的用途。演示级别，不用于生产。

本页只写全部工具共同的内容。一个工具怎样用，看[下面的表](#工具和它们的关系)中它自己的说明。

- 产品目录和分类介绍：[P00 产品总览](../handbook/content/products/P00-overview.md)
- 组件扫描、模型与策略网关、内容安全的详细设计：[P07](../handbook/content/products/P07-core-design.md)
- 测试结果和公共局限：[P08](../handbook/content/products/P08-verification.md)
- 参考产品：[调研资料](../docs/research/README.md)
- 每个目录放什么：[目录](../README.md#目录)
- 工具在运行时怎样协作：[架构说明](../docs/ARCHITECTURE.md)
- 有哪些部署目录，各要准备什么：[部署目录](deploy/README.md)

## 五分钟试一次

需要 [uv](https://docs.astral.sh/uv/)。在 `products/` 目录运行。不联网判定，不改本机的配置；记录写在当前目录的 `demo-state` 中。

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

第 4 行和第 5 行要在终端中输入口令，不能放进脚本。登录只在一条命令中有效，见[登录、退出和忘记口令](#登录退出和忘记口令)。看完关闭这个终端（`ADSS_HOME` 只在其中有效），再删除 `demo-state`。`--llm off` 只用规则，漏掉的内容比使用大模型时多，所以最好的结果是"需要人看"（退出码 1）。脚本只想拦住"拒绝"时，加 `--fail-on reject`。同样的原因，加了 `--llm off` 以后，`component-trust install …` 还要加 `--accept-risk` 并由本人在终端中确认，`tool-gateway policy pin …` 也要本人确认。

## 安装

| 需要 | 在 `products/` 目录运行 |
|---|---|
| 全部工具 | `uv sync`，再用 `uv run <工具> …` |
| 一个工具 | 依次运行 `uv venv`、`source .venv/bin/activate` 和 `uv pip install ./packages/component-trust`。先激活，才不会装进别的 Python 环境。它需要的公共部分和必需的工具一起安装 |
| 一个工具和它可选的工具 | `uv pip install "./packages/component-trust[registry]"`。方括号中的名称见这个工具的说明 |
| 看已安装的工具 | `uv run python -m inspection_runtime.installed_tools` |

少了可选的工具时，只有用到它的子命令停下来，写明缺哪一个和怎样安装。其余的子命令照常工作。

## 工具和它们的关系

工具的名称链接到它自己的说明：第一条命令、常用任务，以及每个必需和可选的工具用在哪里。

请先按用途查找工具，不要把 `K01`–`K34` 当作工具名称。组件编号是稳定引用；工具名称和用途见仓库根目录的 [`catalog/tools.yaml`](../catalog/tools.yaml) 与 [`catalog/components.yaml`](../catalog/components.yaml)。

`handbook/site/build/sync.mjs` 从 `catalog/tools.yaml` 读取用途，从各工具的 `packages/<工具>/pyproject.toml` 读取核心任务和依赖。测试把依赖与代码中的导入比较。`ci/check_isolation.py` 在只有这个工具和必需部分的环境中，逐个运行核心任务和它自己的测试。

<!-- sync:tools -->
| 工具 | 用途 | 核心任务 | 必需的工具 | 可选的工具 |
|---|---|---|---|---|
| [`action-verification`](packages/action-verification/README.md) | 关键操作执行前的带外核验 | 登记一个高风险请求，核对以后才能执行 | — | `nonhuman-identity` |
| [`agent-assessment`](packages/agent-assessment/README.md) | 外部 Agent、扫描器和模型安全评估 | 按卡片检查外部 AI Agent，给出准入结论 | — | `component-trust`、`execution-isolation`、`tool-gateway` |
| [`ai-asset-registry`](packages/ai-asset-registry/README.md) | AI 资产登记、定级和准入 | 登记资产并定级 | — | — |
| [`coding-agent-hooks`](packages/coding-agent-hooks/README.md) | 编码 Agent 的动作与代码检查 | 检查编码 Agent 将要执行的命令，再按编码规范检查它写的代码 | — | `component-trust` |
| [`component-trust`](packages/component-trust/README.md) | Skill、MCP 和模型文件扫描与登记 | 扫描 Skill，给出裁决 | — | `ai-asset-registry`、`execution-isolation` |
| [`configuration-checks`](packages/configuration-checks/README.md) | 终端、云端、部署和网关配置检查 | 检查部署文件，生成编码 Agent 的托管基线 | — | `execution-isolation`、`component-trust` |
| [`content-labeling`](packages/content-labeling/README.md) | AI 生成内容标识与校验 | 为文件加 AI 生成标识，再检查它 | — | — |
| [`content-protection`](packages/content-protection/README.md) | 内容防护、检索访问和敏感数据识别 | 检查一段文字，拦截密钥和注入 | — | — |
| [`credential-management`](packages/credential-management/README.md) | 密钥保管、轮换、审计和扫描 | 扫描代码中的密钥 | — | `ai-asset-registry` |
| [`credential-proxy`](packages/credential-proxy/README.md) | 不暴露真实密钥的 API 与 Git 代理 | 检查每个 Agent 能用哪些凭证做什么 | — | `nonhuman-identity`、`credential-management` |
| [`decision-review`](packages/decision-review/README.md) | AI 参与决定的记录与人工复核 | 定义一类需要人工复核的决定 | — | — |
| [`development-review`](packages/development-review/README.md) | 需求、设计、代码和合并请求安全评审 | 不使用模型，检查原型和 AI 生成的应用 | — | `ai-asset-registry`、`content-protection` |
| [`endpoint-inventory`](packages/endpoint-inventory/README.md) | 办公终端与日志中的 AI 资产盘点 | 汇总多台设备的盘点结果，列出没有批准的资产 | — | `ai-asset-registry`、`component-trust` |
| [`execution-isolation`](packages/execution-isolation/README.md) | 程序隔离执行与出站控制 | 检查出站策略 | — | — |
| [`incident-response`](packages/incident-response/README.md) | AI 安全事件检测、分诊和止损 | 对审计日志运行检测规则 | — | `ai-asset-registry`、`component-trust`、`content-protection`、`credential-management`、`model-gateway`、`nonhuman-identity` |
| [`intrusion-decoys`](packages/intrusion-decoys/README.md) | 诱饵凭证发放与入侵发现 | 发放诱饵凭证，发现有人碰诱饵 | — | — |
| [`model-gateway`](packages/model-gateway/README.md) | 模型调用认证、策略、脱敏和日志 | 检查网关配置中会一起失效的备用模型 | `ai-asset-registry`、`content-protection`、`credential-management`、`nonhuman-identity` | — |
| [`nonhuman-identity`](packages/nonhuman-identity/README.md) | Agent 身份、短期令牌和离职核销 | 列出 Agent 身份 | `ai-asset-registry` | `credential-management`、`action-verification`、`decision-review`、`incident-response` |
| [`phishing-response`](packages/phishing-response/README.md) | 可疑邮件分析、上报与演练 | 检查一封邮件 | — | — |
| [`reviewer-directory`](packages/reviewer-directory/README.md) | 评审人员、角色和登录管理 | 登记可以批准的人员 | — | `nonhuman-identity` |
| [`security-dashboard`](packages/security-dashboard/README.md) | 本地只读安全状态控制台 | 把已安装工具的状态放在一个本地页面上 | — | `ai-asset-registry`、`component-trust`、`credential-management`、`decision-review`、`endpoint-inventory`、`incident-response`、`nonhuman-identity`、`tool-gateway` |
| [`tool-gateway`](packages/tool-gateway/README.md) | Agent 工具调用策略、审批和审计 | 核对调用日志的完整性，查看等待批准的调用 | `component-trust`、`credential-management` | `nonhuman-identity` |
<!-- /sync -->

`frameworks/` 中是公共部分，没有命令：`inspection-runtime`（命令行、状态库、报告格式）、`security-policies`（规则和策略）、`execution-control`（停止状态）、`human-approval`（人员、登录和批准）、`conversation-records`（会话和日志接入）、`tool-testing`（只用于测试）。

各工具使用同一个[状态目录](#状态目录)。一个工具只建自己的表。

## 登录、退出和忘记口令

命令写了 `--by <人员>` 时，本人在终端输入口令。

- 开始、放行或改变一件事的步骤要本人登录。只写人员代号不能证明是本人。
- 多数只让一件事停下来的步骤不用登录，日志记下操作系统账号，例如 `tool-gateway policy kill …`、`component-trust registry revoke …` 和 `credential-management disable …`。有的也要登录，例如 `component-trust package refuse …`、`endpoint-inventory revoke-device …`、`model-gateway gateway-key block …` 和 `decision-review stop …`。准备应急步骤时，先看命令的 `--help` 有没有必填的 `--by`。
- 人员目录为空时，有的命令可以不写 `--by`，但是要有人在终端前办理。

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
- 检查命令读到空文件或空的标准输入时，多数返回 3。`credential-management scan …` 写"没有内容可检查"并返回 0。
- 目录中没有可以检查的内容时，多数检查命令写"没有内容可检查"并返回 0。这不表示通过，也不能用于 `ai-asset-registry record-check …`。`component-trust scan …` 返回 1，`component-trust scan-model …` 和 `configuration-checks model-gateway …` 返回 3。
- 两个提交之间没有改动时，`development-review changes …` 和 `development-review merge-request run …` 返回 3。先取到最新的目标分支。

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
- Hook 的拒绝、询问、故障、申诉和看不清的动作放在结果的 `events` 中。没有设置 `RESULT_OUTLET` 时，这些事件只在本机；用 `coding-agent-hooks --status` 查看。误报申诉的 `id` 是判定的编号加 `-D`。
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

由 `handbook/site/build/sync.mjs` 生成。组件名称来自 `catalog/components.yaml`，命令来自产品总览（P00）第 3 节，模块按源文件第一行的组件编号归组。

<!-- sync:modules -->
| 组件 | 名称 | 命令 | 模块（在各包的 `src/` 中） |
|---|---|---|---|
| K01 | AI 资产与准入平台（K01） | `ai-asset-registry` | `ai_asset_registry/__init__.py`、`ai_asset_registry/asset_commands.py`、`ai_asset_registry/asset_intake.py`、`ai_asset_registry/name_comparison.py`、`ai_asset_registry/public_exposure.py`、`ai_asset_registry/supplier_impact.py`、`ai_asset_registry/training_data.py` |
| K02 | 影子 AI 发现（K02） | `endpoint-inventory` | `endpoint_inventory/__init__.py`、`endpoint_inventory/approved_standard.py`、`endpoint_inventory/browser_extensions.py`、`endpoint_inventory/client_catalog.py`、`endpoint_inventory/collector_health.py`、`endpoint_inventory/collector_package.py`、`endpoint_inventory/component_inventory.py`、`endpoint_inventory/component_reference.py`、`endpoint_inventory/device_directory.py`、`endpoint_inventory/device_registry.py`、`endpoint_inventory/endpoint_alerts.py`、`endpoint_inventory/endpoint_collector.py`、`endpoint_inventory/endpoint_commands.py`、`endpoint_inventory/fleetdm_results.py`、`endpoint_inventory/fleetdm_sightings.py`、`endpoint_inventory/impact_query.py`、`endpoint_inventory/inventory_command.py`、`endpoint_inventory/investigation_view.py`、`endpoint_inventory/macos_collection.py`、`endpoint_inventory/model_endpoints.py`、`endpoint_inventory/removal_cases.py`、`endpoint_inventory/report_service.py`、`endpoint_inventory/report_store.py`、`endpoint_inventory/risk_trends.py`、`endpoint_inventory/service_discovery.py`、`endpoint_inventory/snapshot_history.py`、`endpoint_inventory/snapshot_inventory.py`、`endpoint_inventory/usage_reconciliation.py`、`endpoint_inventory/version_ranges.py`、`security_policies/client_settings.py`、`security_policies/package_reference.py`、`security_policies/provider_catalog.py`、`security_policies/service_catalog.py` |
| K03 | AI 组件准入扫描器（K03） | `component-trust scan`、`component-trust scan-model`、`component-trust package`、`component-trust verdicts`、`component-trust package-proxy-rules` | `component_trust/__init__.py`、`component_trust/client_config.py`、`component_trust/component_discovery.py`、`component_trust/component_scan.py`、`component_trust/imported_verdicts.py`、`component_trust/model_file_scan.py`、`component_trust/other_scanner_results.py`、`component_trust/package_check.py`、`component_trust/package_proxy_rules.py`、`component_trust/source_readings.py`、`component_trust/verdict_exchange.py`、`security_policies/instruction_files.py`、`security_policies/package_reference.py` |
| K04 | 内部制品仓库与 MCP 注册中心（K04） | `component-trust registry`、`component-trust marketplace`、`component-trust install`、`component-trust check-installed-skills` | `component_trust/artifact_registry.py`、`component_trust/bundled_servers.py`、`component_trust/component_kinds.py`、`component_trust/installed_components.py`、`component_trust/plugin_marketplace.py`、`component_trust/quarantined_install.py` |
| K05 | 红队与评估流水线（K05） | `agent-assessment safety-regression`、`agent-assessment scanner-accuracy`、`agent-assessment acceptance` | `agent_assessment/__init__.py`、`agent_assessment/agent_acceptance.py`、`agent_assessment/safety_regression.py`、`agent_assessment/scanner_accuracy.py` |
| K06 | 模型调用网关（K06） | `model-gateway` | `conversation_records/conversation_sessions.py`、`conversation_records/gateway_log_import.py`、`model_gateway/__init__.py`、`model_gateway/content_policy_checks.py`、`model_gateway/gateway_keys.py`、`model_gateway/message_text.py`、`model_gateway/model_routing.py`、`security_policies/model_pinning.py` |
| K07 | Agent 工具策略网关（K07） | `tool-gateway mcp`、`tool-gateway policy`、`tool-gateway shared-mcp`、`tool-gateway approvals`、`tool-gateway platform-decisions` | `security_policies/tool_call_policy.py`、`security_policies/trust_risk_matrix.py`、`tool_gateway/__init__.py`、`tool_gateway/approval_notices.py`、`tool_gateway/approval_page.py`、`tool_gateway/approval_rules.py`、`tool_gateway/approval_sessions.py`、`tool_gateway/call_gateway.py`、`tool_gateway/data_levels.py`、`tool_gateway/mcp_service.py`、`tool_gateway/platform_decisions.py`、`tool_gateway/result_cleaning.py`、`tool_gateway/shared_mcp_gateway.py` |
| K08 | 内容护栏与违规意图识别（K08） | `content-protection guard`、`content-protection intent`、`content-protection content-policy`、`content-protection gateway-guardrails` | `content_protection/__init__.py`、`content_protection/content_guard.py`、`content_protection/content_policy.py`、`content_protection/folded_text.py`、`content_protection/gateway_guardrails.py`、`content_protection/intent_command.py`、`content_protection/link_checks.py`、`content_protection/system_prompt_leak.py`、`security_policies/content_inspection.py`、`security_policies/redaction.py`、`security_policies/tool_call_intent.py` |
| K09 | RAG 访问安全层（K09） | `content-protection retrieval` | `content_protection/retrieval_access.py` |
| K10 | 敏感数据识别与 DLP（K10） | `content-protection sensitive-data` | `content_protection/data_classification.py` |
| K11 | 密钥管理与密钥扫描（K11） | `credential-management` | `credential_management/__init__.py`、`credential_management/application_key_audit.py`、`credential_management/credential_command.py`、`credential_management/credential_vault.py`、`credential_management/external_vault.py`、`credential_management/key_matching.py`、`credential_management/provider_revocation.py`、`security_policies/application_source_rules.py`、`security_policies/secret_detection.py` |
| K12 | 非人类身份与短期凭证（K12） | `nonhuman-identity agent`、`nonhuman-identity offboarding`、`nonhuman-identity company-login`、`nonhuman-identity person-rights`、`nonhuman-identity application-grants`、`incident-response agent-risk` | `incident_response/agent_risk.py`、`nonhuman_identity/__init__.py`、`nonhuman_identity/agent_identities.py`、`nonhuman_identity/application_access.py`、`nonhuman_identity/application_grants.py`、`nonhuman_identity/company_login.py`、`nonhuman_identity/company_login_command.py`、`nonhuman_identity/gateway_login.py`、`nonhuman_identity/offboarding.py`、`nonhuman_identity/person_rights.py` |
| K13 | 研发 Agent 基线管理（K13） | `configuration-checks baseline`、`development-review coding-standard` | `configuration_checks/__init__.py`、`configuration_checks/workstation/managed_baseline.py`、`configuration_checks/workstation/policy_entry_points.py`、`development_review/__init__.py`、`development_review/coding_standard.py` |
| K14 | 一次性执行沙箱（K14） | `execution-isolation sandbox` | `execution_isolation/__init__.py`、`execution_isolation/disposable_sandbox.py` |
| K15 | 出站控制与终端检测（K15） | `execution-isolation egress`、`credential-proxy` | `credential_proxy/__init__.py`、`credential_proxy/proxy_service.py`、`execution_isolation/network_egress.py`、`security_policies/outbound_addresses.py` |
| K16 | AI 遥测与 SIEM 检测（K16） | `incident-response detection`、`incident-response triage` | `incident_response/__init__.py`、`incident_response/alert_outlet.py`、`incident_response/alert_triage.py`、`incident_response/event_detection.py` |
| K17 | Agent 事件止损编排（K17） | `incident-response containment` | `incident_response/containment.py` |
| K18 | AI 决策记录与质检（K18） | `decision-review` | `decision_review/__init__.py`、`decision_review/decision_records.py` |
| K19 | AI 内容标识（K19） | `content-labeling` | `content_labeling/__init__.py`、`content_labeling/labels.py` |
| K20 | AI 代码审计工作台（K20） | `development-review code`、`development-review merge-request` | `development_review/audit_skills.py`、`development_review/code_audit.py`、`development_review/finding_objections.py`、`development_review/finding_owners.py`、`development_review/finding_threads.py`、`development_review/gitlab_adapter.py`、`development_review/merge_request_audit.py`、`development_review/merge_request_command.py`、`development_review/model_patience.py`、`development_review/requirement_check.py`、`development_review/unfinished_audit.py` |
| K21 | 反钓鱼分析与上报（K21） | `phishing-response` | `phishing_response/__init__.py`、`phishing_response/mail_reports.py` |
| K22 | 高风险操作带外核验（K22） | `action-verification` | `action_verification/__init__.py`、`action_verification/budget_ledger.py`、`action_verification/out_of_band.py`、`action_verification/verification_command.py` |
| K23 | AI 变更安全闸门（K23） | `development-review changes` | `development_review/change_checks.py`、`security_policies/instruction_files.py` |
| K24 | 需求与设计安全评审（K24） | `development-review design` | `development_review/design_review.py` |
| K25 | 原型与生成应用检查（K25） | `development-review prototype` | `development_review/prototype_checks.py`、`security_policies/application_source_rules.py` |
| K26 | AI 部署与行为基线检查（K26） | `configuration-checks repository`、`configuration-checks deployment`、`configuration-checks component-vulnerabilities`、`configuration-checks behaviour-drift` | `configuration_checks/behaviour_drift.py`、`configuration_checks/deployment/deployment_boundary.py`、`configuration_checks/deployment/service_authentication.py`、`configuration_checks/repository/repair_advice.py`、`configuration_checks/repository/repository_baseline.py`、`configuration_checks/repository/repository_reports.py`、`configuration_checks/repository/repository_review.py`、`configuration_checks/untrusted_files.py`、`configuration_checks/version_order.py`、`configuration_checks/vulnerabilities/component_versions.py`、`configuration_checks/vulnerabilities/component_vulnerabilities.py`、`configuration_checks/vulnerabilities/vulnerability_records.py`、`configuration_checks/vulnerabilities/vulnerability_update.py` |
| K27 | AI 工作流编排审计（K27） | `configuration-checks workflow` | `configuration_checks/workflow_review.py` |
| K28 | 外部 Agent 准入评估（K28） | `agent-assessment admission` | `agent_assessment/external_agent_review.py` |
| K29 | AI 网关配置审计（K29） | `configuration-checks model-gateway` | `configuration_checks/gateway/agentgateway_configuration.py`、`configuration_checks/gateway/gateway_configuration.py`、`configuration_checks/gateway/gateway_mcp_servers.py`、`configuration_checks/gateway/guardrail_settings.py`、`configuration_checks/gateway/higress_configuration.py`、`configuration_checks/gateway/relay_content.py`、`configuration_checks/model_upstreams.py`、`security_policies/model_pinning.py` |
| K30 | AI 账号与浏览器管控（K30） | `configuration-checks baseline`、`configuration-checks client-access` | `configuration_checks/workstation/client_access.py`、`configuration_checks/workstation/managed_baseline.py`、`endpoint_inventory/usage_reconciliation.py`、`security_policies/client_settings.py`、`security_policies/provider_catalog.py` |
| K31 | Agent 运行环境体检（K31） | `configuration-checks runtime`、`configuration-checks personal-agent` | `configuration_checks/agent_runtime/environment_probe.py`、`configuration_checks/agent_runtime/personal_agent.py`、`configuration_checks/agent_runtime/personal_agent_channels.py`、`configuration_checks/agent_runtime/personal_agent_folders.py`、`configuration_checks/agent_runtime/personal_agent_known_settings.py`、`configuration_checks/agent_runtime/runtime_assessment.py` |
| K32 | 云端研发环境检查（K32） | `configuration-checks cloud-development` | `configuration_checks/cloud_development.py` |
| K33 | 员工 AI 违规意图识别（K33） | `incident-response violation-cases` | `incident_response/violation_cases.py` |
| K34 | 入侵诱饵与诱饵凭证（K34） | `intrusion-decoys credentials`、`intrusion-decoys example`、`intrusion-decoys bundle`、`intrusion-decoys serve`、`intrusion-decoys probe`、`intrusion-decoys collect`、`intrusion-decoys report` | `intrusion_decoys/__init__.py`、`intrusion_decoys/contact_alerts.py`、`intrusion_decoys/contact_events.py`、`intrusion_decoys/credential_marks.py`、`intrusion_decoys/decoy_bundle.py`、`intrusion_decoys/decoy_credentials.py`、`intrusion_decoys/decoy_pages.py`、`intrusion_decoys/decoy_probe.py`、`intrusion_decoys/decoy_service.py`、`intrusion_decoys/example_look.py`、`intrusion_decoys/session_report.py` |

公共入口不属于单个组件：

| 命令 | 做什么 | 模块（在各包的 `src/` 中） |
|---|---|---|
| `reviewer-directory` | 登记批准人和评审人的身份与口令，处理离职和调岗 | `reviewer_directory/reviewer_command.py` |
| `coding-agent-hooks` | 由 Claude Code 和 Codex 调用：安装、写入或加载组件之前扫描；修改流水线和控制 Agent 的设置之前询问；写完代码后按规范检查。`--dispute` 登记误报申诉；`--status` 查看事件送到哪里 | `coding_agent_hooks/client_events.py` |
| `security-dashboard` | 在本机网页中查看全部产品的状态，只读 | `security_dashboard/read_only_console.py` |
<!-- /sync -->

## 更多演示

以下命令在 `products/` 目录运行。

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

## 状态目录

全部工具使用同一个状态目录：变量 `ADSS_HOME` 指定的目录，没有设置时是 `~/.adss`。

- 其中有密钥，不要共享。备份时，`adss.db` 和 `keys/master.key` 一起备份。
- Agent 不能写这个目录：用沙箱、另一个系统用户，或把状态放在服务端。
- 试用时把 `ADSS_HOME` 设为一个新目录，看完删除它。

状态目录中只有一个数据库 `adss.db` 和一份审计日志 `audit.jsonl`。旧版本的 `gate.db` 在第一次运行时自动移入 `adss.db`。升级前先停止正在运行的网关和出站代理：旧进程读不到移走的熔断状态，会拒绝全部调用。旧版本中 K33 和 K17 的案件表同名。新版本第一次写数据库时，把 K33 的案件移到表 `intent_cases`，不需要人工操作，K17 的处置记录不变。

## 大模型判定

`component-trust scan`、`component-trust install`、`coding-agent-hooks`、`agent-assessment scanner-accuracy` 和 `tool-gateway policy pin …` 默认调用 Claude（`claude-opus-5-5`），会产生费用。下列命令只使用你设置的端点（`ADSS_LLM_BASE_URL` 和 `ADSS_LLM_MODELS`），没有设置时不调用模型：`development-review` 的 `code`、`merge-request` 和 `design`，`agent-assessment safety-regression`，`content-protection retrieval`，`phishing-response`，`incident-response` 的 `triage` 和 `violation-cases`。**被扫描的内容会发送给模型服务**，密钥和个人信息在发送前脱敏。

| 变量 | 作用 |
|---|---|
| `ADSS_LLM_BASE_URL` | OpenAI 兼容端点，例如 `http://127.0.0.1:3425/v1`。设置后不再使用 Claude |
| `ADSS_LLM_MODELS` | 该端点上的模型，用逗号分隔；前一个失败时使用下一个 |
| `ADSS_LLM_API_KEY` | 该端点的密钥，可选 |
| `ADSS_LLM_BACKEND` | `auto`（默认）：先用 API，不可用时改用 `claude` 命令；也可以指定 `api` 或 `claude-cli` |
| `ADSS_LLM_MODEL` | 更换 Claude 模型 |
| `RESULT_OUTLET` | 结果出口的配置文件，写绝对路径。Hook 的事件也从这里送出。用基线文件的 `result_outlet` 下发给 Claude Code；Codex 由设备管理另外设置 |

API 凭证：运行 `ant auth login`，或设置 `ANTHROPIC_API_KEY`。大模型不可用时，裁决最好也只是 REVIEW，不会是 PASS。

## 样本

`samples/malicious/` 中的样本是惰性的：地址都使用 `.invalid` 保留域名。不要把它们装进真实的 Agent。
