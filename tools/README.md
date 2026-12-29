# ADSS 工具 MVP

《AI研发安全方案与产品》全部 34 个组件的可运行版本，分成 22 个工具。每个工具可以单独安装和运行，名称说明它的用途。演示级别，不用于生产。

- 产品目录和分类介绍：[P00 产品总览](../handbook/content/capabilities/overview/P00-overview.md)
- 组件扫描、模型与策略网关、内容安全的详细设计：[P07](../handbook/content/capabilities/design/P07-core-design.md)
- 测试结果和公共局限：[P08](../handbook/content/capabilities/verification/P08-verification.md)
- 参考产品：[调研资料](../docs/research/README.md)
- 每个目录放什么：[目录](../README.md#目录)
- 工具在运行时怎样协作：[架构说明](../docs/ARCHITECTURE.md)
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

第 4 行和第 5 行要在终端中输入口令，不能放进脚本。登录只在一条命令中有效，见[登录、退出和忘记口令](#登录退出和忘记口令)。看完关闭这个终端（`ADSS_HOME` 只在其中有效），再删除 `demo-state`。`--llm off` 只用规则，漏掉的内容比使用大模型时多，所以最好的结果是"需要人看"（退出码 1）。脚本只想拦住"拒绝"时，加 `--fail-on reject`。同样的原因，加了 `--llm off` 以后，`component-trust install …` 还要加 `--accept-risk` 并由本人在终端中确认，`tool-gateway policy pin …` 也要本人确认。

## 安装

| 需要 | 在 `tools/` 目录运行 |
|---|---|
| 全部工具 | `uv sync`，再用 `uv run <工具> …` |
| 一个工具 | 依次运行 `uv venv`、`source .venv/bin/activate` 和 `uv pip install ./packages/component-trust`。先激活，才不会装进别的 Python 环境。它需要的公共部分和必需的工具一起安装 |
| 一个工具和它可选的工具 | `uv pip install "./packages/component-trust[registry]"`。方括号中的名称见这个工具的 `pyproject.toml` |
| 看已安装的工具 | `uv run python -m inspection_runtime.installed_tools` |

少了可选的工具时，只有用到它的子命令停下来，写明缺哪一个和怎样安装。其余的子命令照常工作。

## 工具和它们的关系

请先按用途查找工具，不要把 `K01`–`K34` 当作工具名称。组件编号是稳定引用；工具名称和用途见仓库根目录的 [`catalog/tools.yaml`](../catalog/tools.yaml) 与 [`catalog/components.yaml`](../catalog/components.yaml)。

`handbook/site/build/sync.mjs` 从 `catalog/tools.yaml` 读取用途，从各工具的 `packages/<工具>/pyproject.toml` 读取核心任务和依赖。测试把依赖与代码中的导入比较。`ci/check_isolation.py` 在只有这个工具和必需部分的环境中，逐个运行核心任务和它自己的测试。

<!-- sync:tools -->
| 工具 | 用途 | 核心任务 | 必需的工具 | 可选的工具 |
|---|---|---|---|---|
| `action-verification` | 关键操作执行前的带外核验 | 登记一个高风险请求，核对以后才能执行 | — | `nonhuman-identity`：budget reserve 和 submit：核对 Agent 的令牌 |
| `agent-assessment` | 外部 Agent、扫描器和模型安全评估 | 按卡片检查外部 AI Agent，给出准入结论 | — | `component-trust`：scanner-accuracy：被测的扫描器<br>`execution-isolation`：admission：在沙箱中试运行候选 Agent<br>`tool-gateway`：safety-regression：带网关的对照组 |
| `ai-asset-registry` | AI 资产登记、定级和准入 | 登记资产并定级 | — | — |
| `coding-agent-hooks` | 编码 Agent 的动作与代码检查 | 检查编码 Agent 将要执行的命令，再按编码规范检查它写的代码 | — | `component-trust`：扫描将要安装、写入或使用的 Skill 和 MCP；没有它时，这些操作被阻断 |
| `component-trust` | Skill、MCP 和模型文件扫描与登记 | 扫描 Skill，给出裁决 | — | `ai-asset-registry`：registry bom：列出已批准的模型<br>`execution-isolation`：registry submit：动态测试；没有它时，报告写明没有测试 |
| `configuration-checks` | 终端、云端、部署和网关配置检查 | 检查部署文件，生成编码 Agent 的托管基线 | — | `execution-isolation`：runtime：在沙箱中探测隔离是否有效<br>`component-trust`：model-gateway 和 repository：检查 LiteLLM 后面的 MCP Server；没有它时，转人工 |
| `content-labeling` | AI 生成内容标识与校验 | 为文件加 AI 生成标识，再检查它 | — | — |
| `content-protection` | 内容防护、检索访问和敏感数据识别 | 检查一段文字，拦截密钥和注入 | — | — |
| `credential-management` | 密钥保管、轮换、审计和扫描 | 扫描代码中的密钥 | — | `ai-asset-registry`：audit：核对应用是否批准（KEY10）；没有它时，报告写明没有核对 |
| `credential-proxy` | 不暴露真实密钥的 API 与 Git 代理 | 检查每个 Agent 能用哪些凭证做什么 | — | `nonhuman-identity`：核对 Agent 的令牌，签发令牌；没有它时，代理不启动<br>`credential-management`：真实密钥只在密钥库中；没有它时，代理不启动 |
| `decision-review` | AI 参与决定的记录与人工复核 | 定义一类需要人工复核的决定 | — | — |
| `development-review` | 需求、设计、代码和合并请求安全评审 | 不使用模型，检查原型和 AI 生成的应用 | — | `ai-asset-registry`：design：定级；code 和 merge-request 的 --registered-only<br>`content-protection`：design、code 和 merge-request：代码和文档送给模型之前的数据分级 |
| `endpoint-inventory` | 办公终端与日志中的 AI 资产盘点 | 汇总多台设备的盘点结果，列出没有批准的资产 | — | `ai-asset-registry`：核对资产是否批准；没有它时，全部按未批准处理<br>`component-trust`：local：扫描发现的 Skill 和 MCP；中心服务：查组件包有没有被拒绝 |
| `execution-isolation` | 程序隔离执行与出站控制 | 检查出站策略 | — | — |
| `incident-response` | AI 安全事件检测、分诊和止损 | 对审计日志运行检测规则 | — | `ai-asset-registry`：detection affected 和 settle：受影响的资产；没有它时，检测把模型都当作没有登记，分诊写明没有核对；agent-risk：资产卡片<br>`component-trust`：处置步骤 revoke_component；没有它时转为人工步骤<br>`content-protection`：处置步骤 take_down<br>`credential-management`：处置步骤 disable_secret 和 disable_secrets_of<br>`model-gateway`：处置步骤 disable_model<br>`nonhuman-identity`：agent-risk；处置步骤 revoke_identity |
| `intrusion-decoys` | 诱饵凭证发放与入侵发现 | 发放诱饵凭证，发现有人碰诱饵 | — | — |
| `model-gateway` | 模型调用认证、策略、脱敏和日志 | 检查网关配置中会一起失效的备用模型 | `ai-asset-registry`：每次调用都核对模型是否批准<br>`content-protection`：每次调用都给内容分级并检查<br>`credential-management`：提供方的密钥只在密钥库中<br>`nonhuman-identity`：每次调用都核对调用者的令牌 | — |
| `nonhuman-identity` | Agent 身份、短期令牌和离职核销 | 列出 Agent 身份 | `ai-asset-registry`：每个身份属于一项已登记的资产 | `credential-management`：网页登录：公司登录的客户端密钥只在密钥库中<br>`action-verification`、`credential-management`、`decision-review`、`incident-response`：offboarding：查找离职人员名下的核验、密钥、复核和授权；没有装的工具逐项列出，并返回未完成 |
| `phishing-response` | 可疑邮件分析、上报与演练 | 检查一封邮件 | — | — |
| `reviewer-directory` | 评审人员、角色和登录管理 | 登记可以批准的人员 | — | `nonhuman-identity`：deactivate 和 change-role：查找此人名下的身份和批准；没有它时，写明没有核对 |
| `security-dashboard` | 本地只读安全状态控制台 | 把已安装工具的状态放在一个本地页面上 | — | `ai-asset-registry`、`component-trust`、`credential-management`、`decision-review`、`endpoint-inventory`、`incident-response`、`nonhuman-identity`、`tool-gateway`：每个工具在页面上是一栏；没有安装的写“没有安装” |
| `tool-gateway` | Agent 工具调用策略、审批和审计 | 核对调用日志的完整性，查看等待批准的调用 | `component-trust`：登记工具清单之前必须扫描<br>`credential-management`：下游的密钥只在密钥库中 | `nonhuman-identity`：shared-mcp：核对公司登录和换取令牌 |
<!-- /sync -->

`frameworks/` 中是公共部分，没有命令：`inspection-runtime`（命令行、状态库、报告格式）、`security-policies`（规则和策略）、`execution-control`（停止状态）、`human-approval`（人员、登录和批准）、`conversation-records`（会话和日志接入）、`tool-testing`（只用于测试）。

各工具使用同一个状态目录。一个工具只建自己的表。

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
| K13 | 研发 Agent 基线管理（K13） | `configuration-checks baseline`、`development-review coding-standard` | `configuration_checks/__init__.py`、`configuration_checks/managed_baseline.py`、`configuration_checks/policy_entry_points.py`、`development_review/__init__.py`、`development_review/coding_standard.py` |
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
| K26 | AI 部署与行为基线检查（K26） | `configuration-checks repository`、`configuration-checks deployment`、`configuration-checks component-vulnerabilities`、`configuration-checks behaviour-drift` | `configuration_checks/behaviour_drift.py`、`configuration_checks/component_versions.py`、`configuration_checks/component_vulnerabilities.py`、`configuration_checks/deployment_boundary.py`、`configuration_checks/repair_advice.py`、`configuration_checks/repository_baseline.py`、`configuration_checks/repository_reports.py`、`configuration_checks/repository_review.py`、`configuration_checks/service_authentication.py`、`configuration_checks/untrusted_files.py`、`configuration_checks/version_order.py`、`configuration_checks/vulnerability_records.py`、`configuration_checks/vulnerability_update.py` |
| K27 | AI 工作流编排审计（K27） | `configuration-checks workflow` | `configuration_checks/workflow_review.py` |
| K28 | 外部 Agent 准入评估（K28） | `agent-assessment admission` | `agent_assessment/external_agent_review.py` |
| K29 | AI 网关配置审计（K29） | `configuration-checks model-gateway` | `configuration_checks/agentgateway_configuration.py`、`configuration_checks/gateway_configuration.py`、`configuration_checks/gateway_mcp_servers.py`、`configuration_checks/guardrail_settings.py`、`configuration_checks/higress_configuration.py`、`configuration_checks/model_upstreams.py`、`configuration_checks/relay_content.py`、`security_policies/model_pinning.py` |
| K30 | AI 账号与浏览器管控（K30） | `configuration-checks baseline`、`configuration-checks client-access` | `configuration_checks/client_access.py`、`configuration_checks/managed_baseline.py`、`endpoint_inventory/usage_reconciliation.py`、`security_policies/client_settings.py`、`security_policies/provider_catalog.py` |
| K31 | Agent 运行环境体检（K31） | `configuration-checks runtime`、`configuration-checks personal-agent` | `configuration_checks/environment_probe.py`、`configuration_checks/personal_agent.py`、`configuration_checks/personal_agent_channels.py`、`configuration_checks/personal_agent_folders.py`、`configuration_checks/personal_agent_known_settings.py`、`configuration_checks/runtime_assessment.py` |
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

`--format sarif` 用于 CI，示例见 `.github/workflows/scan-and-publish-handbook.yml`。业务仓库可以从 `deploy/pipelines/github/github-component-scan.yml` 或 `deploy/pipelines/gitlab/gitlab-component-scan.yml` 开始，它们没有在真实的平台上运行过。

让员工和 CI 只从公司的代理安装 npm 包，见 [`deploy/services/package-proxy/README.md`](deploy/services/package-proxy/README.md)。在本机启动过，用真实的 npm 客户端试过。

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
| `skills/secure-review/` | 评审代码变更：Agent 找问题，另一个子 Agent 反驳，`scripts/check_review.py` 核对引文和覆盖。方法见[第 25 章](../handbook/content/solution/ai-for-security/25-ai-for-code-security.md) 3.3 |

> 用户自己在终端运行 `claude mcp add` 或 `/plugin install` 时，没有 Hook 会触发。请用 `component-trust install` 代替；会话启动时，插件也会检查未登记和被改动的 Skill。

## Codex

`.codex-plugin/plugin.json` 和 `hooks/codex.json` 提供同样的 Hook。按 Codex 文档安装本地插件后，在 `/hooks` 中审阅并信任它，否则 Hook 不会运行。Codex 的 Hook 不支持"询问"，所以 REVIEW 也会阻断。

## 安全编码规范

来源是 `frameworks/security-policies/src/security_policies/resources/secure_coding_standard.yaml`。企业复制一份再修改，用 `--standard <文件>` 或变量 `ADSS_STANDARD` 指定。安装到系统目录后自动使用，不用设置变量；查找的顺序是参数、变量、系统目录、自带的示例。从公司文档写规则的例子在 `examples/company-standard/`。例外也写在这个文件中。

```bash
uv run development-review coding-standard compile --out <输出目录>   # 各工具的规范文件
sudo deploy/workstation/coding-standard/install-standard.sh <输出目录> [基线目录]                # 装到一台 macOS 或 Linux 电脑；用 Jamf Pro 下发见 deploy/workstation/jamf/
uv run development-review coding-standard sync <仓库>                # 写进仓库
uv run development-review coding-standard check <仓库>               # 仓库中的规范是否缺失或过期；--host 检查本机
uv run development-review coding-standard scan <代码目录>            # 用规范中的检查扫描代码
uv run development-review coding-standard repositories               # 每个仓库用的是哪个版本；来自合并请求审计
```

做法见[第 05 章](../handbook/content/solution/scenarios/05-ai-assisted-development.md) 6.6 节。

## 托管基线的文件放在哪里

`configuration-checks baseline compile <基线> --out <目录>` 另外生成 `npmrc`、`pip.conf`、`brew.env`、`codex-managed_config.toml`、`squid-egress.conf` 和三个 `.plist`：

| 文件 | 放在员工电脑的哪里 |
|---|---|
| `npmrc` | npm 的全局配置，位置用 `npm config get globalconfig` 查看 |
| `pip.conf` | macOS：`/Library/Application Support/pip/pip.conf`；Linux：`/etc/pip.conf` |
| `brew.env` | `/etc/homebrew/brew.env` |
| `codex-managed_config.toml` | `/etc/codex/managed_config.toml` |
| `com.anthropic.claudecode.plist`、`com.google.Chrome.plist`、`com.microsoft.Edge.plist` | 不直接放置。在 MDM 中作为配置描述文件的自定义设置上传 |
| `squid-egress.conf` | 公司的出站代理，不放在员工电脑上 |
| `secure_coding_standard.yaml` | 不单独放置。`deploy/workstation/coding-standard/install-standard.sh` 用它核对规范目录和基线目录是同一个版本 |

## 终端盘点

`endpoint-inventory` 盘点员工电脑和日志中的 AI 服务、组件和模型入口。出现投毒通报时，它列出受影响的设备。
怎样单独安装、第一条命令和常用任务，见[它的说明](packages/endpoint-inventory/README.md)。

## 合并请求审计

```bash
uv run development-review merge-request run main --repo <仓库> --out <报告目录>   # 本机；--no-ai 只用规则，不发送代码，不算完成审计
```

退出码：0 审计完成，没有发现；1 需要人判断、审计不完整，或只做了规则检查（`--no-ai`）；2 必须修复。只想在流水线中运行规则时，用 `deploy/pipelines/gitlab/gitlab-change-checks.yml`。

**流水线方式**：用 `deploy/pipelines/gitlab/gitlab-mr-audit.yml`，文件开头写了 GitLab 的设置。

受保护分支再加 `deploy/pipelines/gitlab/gitlab-change-checks.yml`，它只用固定规则，不用模型和令牌。

**增加检查**：`--skill <目录>` 加载公司的审计 Skill，`--requirement <文件>` 对照需求。两者只增加发现。目录中有可执行文件 `audit` 时，按下面的约定运行它：

| 方向 | JSON |
|---|---|
| 标准输入 | `contract_version`（1）、`change`（`project`、`base`、`head`、`files`）、`standard`（`version`、`sha256`、`text`）、`requirement`（`source`、`text` 的列表） |
| 标准输出 | `contract_version`（1）、`findings`：每条有 `rule`、`severity`、`title`、`file`、`quote`、`trigger` |

`quote` 逐字复制改动中的一行，否则丢弃。程序在空目录中运行，拿不到审计服务的令牌；它不在沙箱中，所以只加载自己审查过的 Skill。

**集中服务**：

1. 在 GitLab 建一个群组访问令牌给服务：角色 Developer，范围 `api`。写提交状态需要 Developer。
2. 复制 `deploy/services/merge-request-audit/mr-audit.env.example` 为 `deploy/services/merge-request-audit/mr-audit.env`，填写后启动服务：

   ```bash
   docker compose -f deploy/services/merge-request-audit/compose.yaml up -d --build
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

`--registered-only` 只允许资产清单中批准处理 L3 数据的模型。先用 `ai-asset-registry` 登记，或者去掉这个参数。取舍和局限见[第 25 章](../handbook/content/solution/ai-for-security/25-ai-for-code-security.md) 3.9 节。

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
- 到期的记录在服务启动时和运行期间每小时清理。服务停着的时候不会清理，所以要定时运行 `content-protection intent purge`：macOS 用 `deploy/services/conversation-purge/conversation-purge.plist`，Linux 用 `deploy/services/conversation-purge/conversation-purge.cron`，文件开头写明要替换的内容。
- 意图记录的 `finding` 区分违规、允许和无法判断。识别到动作不等于违规。
- 复核案件用 `incident-response violation-cases review …`。误报会关闭告警；例外最多 90 天。
- 原始日志由你自己删除。程序只提示，不会删除你的文件。

## 员工的 AI 网关

员工用公司账号登录，经 LiteLLM 使用模型。部署和检查的步骤见 [`deploy/services/litellm-gateway/README.md`](deploy/services/litellm-gateway/README.md)。只适合试点。整套容器在 GitHub 的主机上用替代的模型和登录服务启动过。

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

## 样本

`samples/malicious/` 中的样本是惰性的：地址都使用 `.invalid` 保留域名。不要把它们装进真实的 Agent。
