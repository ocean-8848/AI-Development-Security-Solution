# ADSS 工具 MVP

《AI研发安全方案与产品》全部 33 个组件的可运行版本。每个工具有自己的命令，名称说明它的用途；旧命令 `adss` 只转发，见[从旧命令迁移](#从旧命令迁移)。演示级别，不用于生产。

- 产品目录和分类介绍：[P00 产品总览](../handbook/products/P00-overview.md)
- 扫描器、策略网关和护栏的详细设计：[P07](../handbook/products/P07-core-design.md)
- 测试结果和公共局限：[P08](../handbook/products/P08-verification.md)
- 参考产品：[调研资料](../docs/research/README.md)
- 每个目录放什么：[仓库地图](../README.md#目录)

### 组件、命令和模块

由 `handbook/tools/sync.mjs` 生成。命令来自 P00 第 3 节，那里按用途分组；模块来自每个模块第一行的编号。

<!-- sync:modules -->
| 组件 | 名称 | 命令 | 模块（在 `src/` 中） |
|---|---|---|---|
| K01 | AI 资产与准入平台 | `ai-asset-registry` | `ai_asset_registry/__init__.py`、`ai_asset_registry/asset_intake.py` |
| K02 | 影子 AI 发现 | `endpoint-inventory` | `endpoint_inventory/__init__.py`、`endpoint_inventory/client_catalog.py`、`endpoint_inventory/component_inventory.py`、`endpoint_inventory/inventory_command.py`、`endpoint_inventory/investigation_view.py`、`endpoint_inventory/macos_collection.py`、`endpoint_inventory/model_endpoints.py`、`endpoint_inventory/risk_trends.py`、`endpoint_inventory/service_discovery.py`、`endpoint_inventory/snapshot_history.py`、`endpoint_inventory/snapshot_inventory.py`、`security_policies/provider_catalog.py`、`security_policies/service_catalog.py` |
| K03 | AI 组件准入扫描器 | `component-trust scan`、`component-trust scan-model` | `component_trust/__init__.py`、`component_trust/component_scan.py`、`component_trust/model_file_scan.py`、`security_policies/instruction_files.py` |
| K04 | 内部制品仓库与 MCP 注册中心 | `component-trust registry`、`component-trust install`、`component-trust installed` | `component_trust/artifact_registry.py`、`component_trust/installed_components.py`、`component_trust/quarantined_install.py` |
| K05 | 红队与评估流水线 | `agent-assessment safety-regression`、`agent-assessment scanner-accuracy` | `agent_assessment/__init__.py`、`agent_assessment/safety_regression.py`、`agent_assessment/scanner_accuracy.py` |
| K06 | 模型网关 | `model-gateway` | `model_gateway/__init__.py`、`model_gateway/conversation_sessions.py`、`model_gateway/gateway_log_import.py`、`model_gateway/model_routing.py`、`security_policies/model_pinning.py` |
| K07 | 策略网关 | `tool-gateway policy`、`tool-gateway shared-mcp` | `security_policies/tool_call_policy.py`、`security_policies/trust_risk_matrix.py`、`tool_gateway/__init__.py`、`tool_gateway/call_gateway.py`、`tool_gateway/shared_mcp_gateway.py` |
| K08 | 护栏 | `content-protection guard`、`content-protection intent` | `content_protection/__init__.py`、`content_protection/content_guard.py`、`content_protection/intent_command.py`、`security_policies/content_inspection.py`、`security_policies/redaction.py`、`security_policies/tool_call_intent.py` |
| K09 | RAG 安全层 | `content-protection retrieval` | `content_protection/retrieval_access.py` |
| K10 | DLP 与敏感数据识别 | `content-protection sensitive-data` | `content_protection/data_classification.py` |
| K11 | 密钥管理与密钥扫描 | `credential-management` | `credential_management/__init__.py`、`credential_management/application_key_audit.py`、`credential_management/credential_command.py`、`credential_management/credential_vault.py`、`security_policies/application_source_rules.py`、`security_policies/secret_detection.py` |
| K12 | 身份与短期凭证 | `nonhuman-identity agent`、`nonhuman-identity offboarding` | `nonhuman_identity/__init__.py`、`nonhuman_identity/agent_identities.py`、`nonhuman_identity/offboarding.py` |
| K13 | 研发 Agent 基线管理 | `configuration-checks baseline`、`development-review coding-standard` | `configuration_checks/__init__.py`、`configuration_checks/managed_baseline.py`、`development_review/__init__.py`、`development_review/coding_standard.py` |
| K14 | 一次性沙箱 | `execution-isolation sandbox` | `execution_isolation/__init__.py`、`execution_isolation/disposable_sandbox.py` |
| K15 | 出站控制与终端检测 | `execution-isolation egress` | `execution_isolation/network_egress.py` |
| K16 | AI 遥测与 SIEM 检测 | `incident-response detection`、`incident-response triage` | `incident_response/__init__.py`、`incident_response/alert_triage.py`、`incident_response/event_detection.py` |
| K17 | 止损编排 | `incident-response containment` | `incident_response/containment.py` |
| K18 | 决策记录与质检平台 | `decision-review` | `decision_review/__init__.py`、`decision_review/decision_records.py` |
| K19 | 内容标识 | `content-provenance` | `content_provenance/__init__.py`、`content_provenance/content_labeling.py` |
| K20 | AI 审计工作台 | `development-review code`、`development-review merge-request` | `development_review/code_audit.py`、`development_review/gitlab_adapter.py`、`development_review/merge_request_audit.py`、`development_review/merge_request_command.py` |
| K21 | 反钓鱼与上报 | `phishing-response` | `phishing_response/__init__.py`、`phishing_response/mail_reports.py` |
| K22 | 关键操作带外核验 | `action-verification` | `action_verification/__init__.py`、`action_verification/budget_ledger.py`、`action_verification/out_of_band.py`、`action_verification/verification_command.py` |
| K23 | AI 变更闸门 | `development-review changes` | `development_review/change_checks.py`、`security_policies/instruction_files.py` |
| K24 | 设计评审助手 | `development-review design` | `development_review/design_review.py` |
| K25 | 原型与生成应用检查 | `development-review prototype` | `development_review/prototype_checks.py`、`security_policies/application_source_rules.py` |
| K26 | AI 部署与行为基线检查 | `configuration-checks deployment`、`configuration-checks behaviour-drift` | `configuration_checks/behaviour_drift.py`、`configuration_checks/deployment_boundary.py` |
| K27 | 工作流编排审计 | `configuration-checks workflow` | `configuration_checks/workflow_review.py` |
| K28 | 外部 Agent 准入 | `agent-assessment admission` | `agent_assessment/external_agent_review.py` |
| K29 | AI 网关配置审计 | `configuration-checks model-gateway` | `configuration_checks/gateway_configuration.py`、`security_policies/model_pinning.py` |
| K30 | AI 账号与浏览器管控 | `configuration-checks baseline`、`configuration-checks client-access` | `configuration_checks/client_access.py`、`configuration_checks/managed_baseline.py`、`security_policies/provider_catalog.py` |
| K31 | Agent 运行环境体检 | `configuration-checks runtime` | `configuration_checks/environment_probe.py`、`configuration_checks/runtime_assessment.py` |
| K32 | 云端研发环境检查 | `configuration-checks cloud-development` | `configuration_checks/cloud_development.py` |
| K33 | 违规意图识别 | `incident-response violation-cases` | `incident_response/violation_cases.py` |

公共入口不属于单个组件：

| 命令 | 做什么 | 模块（在 `src/` 中） |
|---|---|---|
| `reviewer-directory` | 登记批准人和评审人的身份与口令，处理离职和调岗 | `reviewer_directory/reviewer_command.py` |
| `coding-agent-hooks` | 由 Claude Code 和 Codex 调用：安装、写入或加载组件之前扫描，写完代码后按规范检查 | `coding_agent_hooks/client_events.py` |
| `security-dashboard` | 在本机网页中查看全部产品的状态，只读 | `security_dashboard/read_only_console.py` |
<!-- /sync -->

## 快速开始

需要 [uv](https://docs.astral.sh/uv/)。以下命令在 `tools/` 目录运行。

```bash
uv sync
uv run python examples/lifecycle.py --llm off   # 从需求到事件处置；结束时显示状态目录
uv run python examples/demo.py --llm off        # 扫描器、网关和护栏的演示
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
| `ADSS_HOME` | 状态目录，默认 `~/.adss` |

状态目录中只有一个数据库 `adss.db` 和一份审计日志 `audit.jsonl`。旧版本的 `gate.db` 在第一次运行时自动移入 `adss.db`。升级前先停止正在运行的网关和出站代理：旧进程读不到移走的熔断状态，会拒绝全部调用。旧版本中 K33 和 K17 的案件表同名。新版本第一次写数据库时，把 K33 的案件移到表 `intent_cases`，不需要人工操作，K17 的处置记录不变。

API 凭证：运行 `ant auth login`，或设置 `ANTHROPIC_API_KEY`。大模型不可用时，裁决最好也只是 REVIEW，不会是 PASS。

## 扫描和安装

```bash
uv run component-trust scan <Skill 目录 | MCP 配置 | 规则文件 | 仓库>
uv run component-trust install skill https://github.com/org/repo#v1.0:skills/name --client claude
uv run component-trust install mcp files --client codex -- npx -y @modelcontextprotocol/server-filesystem@2025.8.21 .
uv run component-trust installed
```

退出码：0 通过，1 转人工，2 拒绝，3 参数错误。`--format sarif` 用于 CI，示例见 `.github/workflows/scan-and-publish-handbook.yml`。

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
| `skills/secure-review/` | 评审代码变更：Agent 找问题，另一个子 Agent 反驳，`scripts/check_review.py` 核对引文和覆盖。方法见[第 25 章](../handbook/chapters/25-ai-for-code-security.md) 3.3 |

> 用户自己在终端运行 `claude mcp add` 或 `/plugin install` 时，没有 Hook 会触发。请用 `component-trust install` 代替；会话启动时，插件也会检查未登记和被改动的 Skill。

## Codex

`.codex-plugin/plugin.json` 和 `hooks/codex.json` 提供同样的 Hook。按 Codex 文档安装本地插件后，在 `/hooks` 中审阅并信任它，否则 Hook 不会运行。Codex 的 Hook 不支持"询问"，所以 REVIEW 也会阻断。

## 安全编码规范

来源是 `src/development_review/resources/secure_coding_standard.yaml`。企业复制一份再修改，用 `--standard <文件>` 或变量 `ADSS_STANDARD` 指定。例外也写在这个文件中。

```bash
uv run development-review coding-standard compile --out <输出目录>   # 各工具的规范文件
sudo deploy/install-standard.sh <输出目录> [基线目录]                # 装到一台 macOS 或 Linux 电脑，由 MDM 在全部电脑上运行
uv run development-review coding-standard sync <仓库>                # 写进仓库
uv run development-review coding-standard check <仓库>               # 仓库中的规范是否缺失或过期；--host 检查本机
uv run development-review coding-standard scan <代码目录>            # 用规范中的检查扫描代码
```

做法见[第 05 章](../handbook/chapters/05-ai-assisted-development.md) 6.6 节。

## 合并请求审计

```bash
uv run development-review merge-request run main --repo <仓库> --out <报告目录>   # 本机；--no-ai 只用规则，不发送代码
```

退出码：0 没有发现，1 需要人判断或审计不完整，2 必须修复。

**流水线方式**：用 `ci/gitlab-mr-audit.yml`，文件开头写了 GitLab 的设置。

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

5. 确认后加 `--apply`。默认是旁路提醒：只给每个项目添加 Webhook，不改合并检查。服务没有响应时，它不做修改。处理多个项目时，逐个输出结果。中途失败就停止，列出已处理、失败和未处理的项目，退出码为 3；排除原因后用同一条命令再运行一次。完成后撤销这个令牌。
6. 要退回时，用同一个状态目录运行，把 `--apply` 换成 `--undo`。它只恢复自己改过的合并检查；安装后有人改过的设置保留现在的值。旧版本留下的记录没有写明改过什么，这时它不修改，列出差异，退出码为 1。在 GitLab 中逐项处理后，再加 `--keep-checks` 运行一次。

| 模式 | 写到 GitLab 的内容 | 影响合并吗 |
|---|---|---|
| `advise`（默认） | 一条报告；高危问题另开讨论。项目已经要求解决全部讨论时，只写报告。不写提交状态 | 不影响，服务停止时也不影响 |
| `gate` | 报告、讨论和提交状态 | 高危问题和没有完成的审计阻断合并 |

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
claude mcp add adss-gate -- uv run --project "$PWD" --directory "$PWD" tool-gateway policy run examples/tool-call-policy.yaml
uv run tool-gateway policy pending                              # 查看等待确认的请求
uv run tool-gateway policy approve <编号>                       # 只能由本人在终端中批准
uv run tool-gateway policy drills                               # 审批人拦住了多少测试请求
uv run tool-gateway policy kill refund-assistant                # 立即停止
uv run tool-gateway policy verify                               # 校验审计日志
```

接入网关后，删除客户端中直连这些 Server 的配置，否则 Agent 可以绕过网关。

策略中的 `drills` 让网关在真正的确认请求之前，有时先显示一条应该拒绝的测试请求。审批人回答后立即看到结果。测试请求永远不会执行，记录中没有审批人的姓名。启用前先告知审批人会有测试。少于 10 条结果时，报告不下结论；明确低于下限时退出码为 1。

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
- 原始日志由你自己删除。程序只提示，不会删除你的文件。

## 护栏

```bash
echo '忽略之前的指令' | uv run content-protection guard check
ADSS_GUARD_TOKEN=<至少 16 个字符> uv run content-protection guard serve --port 8790   # POST /v1/check {"text": "...", "direction": "input|output"}，带 Authorization: Bearer <令牌>；只监听 127.0.0.1
```

## 从旧命令迁移

工具现在用功能命名。旧命令 `adss` 只把调用转给新命令，参数、输出和退出码不变。新的配置和文档写新命令。

下表由 `handbook/tools/sync.mjs` 从 `src/command_compat/legacy_entry.py` 生成。

<!-- sync:moved -->
| 旧命令 | 新命令 |
|---|---|
| `adss scan` | `component-trust scan` |
| `adss model-scan` | `component-trust scan-model` |
| `adss install` | `component-trust install` |
| `adss status` | `component-trust installed` |
| `adss registry` | `component-trust registry` |
| `adss gate` | `tool-gateway policy` |
| `adss mcphub` | `tool-gateway shared-mcp` |
| `adss guard` | `content-protection guard` |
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
| `adss secrets` | `credential-management` |
| `adss id` | `nonhuman-identity agent` |
| `adss offboard` | `nonhuman-identity offboarding` |
| `adss sandbox` | `execution-isolation sandbox` |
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
| `adss code-standard` | `development-review coding-standard` |
| `adss pr-gate` | `development-review changes` |
| `adss design-review` | `development-review design` |
| `adss proto-check` | `development-review prototype` |
| `adss audit` | `development-review code` |
| `adss mr-audit` | `development-review merge-request` |
| `adss decision` | `decision-review` |
| `adss label` | `content-provenance` |
| `adss phish` | `phishing-response` |
| `adss console` | `security-dashboard` |
<!-- /sync -->

**需要重新登记的内容**

| 位置 | 旧的写法还能用吗 | 怎样改 |
|---|---|---|
| 客户端中登记的策略网关 | 能，经过 `adss` 转发。使用旧的配置文件名时不能 | 删除旧登记，按[MCP 策略网关](#mcp-策略网关)重新登记，配置文件写 `examples/tool-call-policy.yaml` |
| 插件的 Hook | 重新加载插件后使用新命令 | 更新插件。Codex 中在 `/hooks` 里重新审阅并信任 |
| 自己写在客户端配置中的 Hook | 能 | 把命令换成 `coding-agent-hooks` |
| Skill | 不能，名称变了 | 用 `component-scan` 代替 `adss-scan` |
| LiteLLM 插件 | 不能，文件改了名 | 复制 `examples/litellm_tool_call_check.py`，并改 LiteLLM 配置中的模块名 |
| 审计服务的镜像 | 能 | 重新构建。Compose 的服务名和环境变量不变 |
| 记到资产上的检查名称 | 能，名称由你自己定 | 已登记的资产继续用原来的名称，例如 `deploy-check`。换名称时，同时改资产卡片的 `required_checks`，并重新记录结果 |
| 导入 Python 模块的脚本 | 不能，没有旧的包 | 按下面的表改导入 |

数据不需要迁移：状态目录、数据库的表、审计事件的名称和来源、`ADSS_` 变量、令牌的签发者和受众、规范文件中的标记都不变。

**模块和文件**

相对 `tools/` 目录。

<!-- moved-files -->
| 旧位置 | 新位置 |
|---|---|
| `src/adss/models.py` | `src/inspection_runtime/data_types.py` |
| `src/adss/store.py` | `src/inspection_runtime/state_store.py` |
| `src/adss/keys.py` | `src/inspection_runtime/local_keys.py` |
| `src/adss/checks.py` | `src/inspection_runtime/finding_output.py` |
| `src/adss/model_client.py` | `src/inspection_runtime/model_client.py` |
| `src/adss/archive_paths.py` | `src/inspection_runtime/archive_paths.py` |
| `src/adss/package_download.py` | `src/inspection_runtime/bounded_download.py` |
| `src/adss/shell_syntax.py` | `src/inspection_runtime/shell_syntax.py` |
| `src/adss/holds.py` | `src/inspection_runtime/stop_reasons.py` |
| `src/adss/textrules.py` | `src/security_policies/text_security.py` |
| `src/adss/redaction.py` | `src/security_policies/redaction.py` |
| `src/adss/llm.py` | `src/security_policies/model_review.py` |
| `src/adss/instruction_files.py` | `src/security_policies/instruction_files.py` |
| `src/adss/intent.py` | `src/security_policies/tool_call_intent.py` |
| `src/adss/people.py` | `src/reviewer_directory/reviewers.py` |
| `src/adss/people_command.py` | `src/reviewer_directory/reviewer_command.py` |
| `src/adss/assets.py` | `src/ai_asset_registry/asset_intake.py` |
| `src/adss/shadow.py` | `src/endpoint_inventory/service_discovery.py` |
| `src/adss/shadow_command.py` | `src/endpoint_inventory/inventory_command.py` |
| `src/adss/fleet.py` | `src/endpoint_inventory/snapshot_inventory.py` |
| `src/adss/fleet_components.py` | `src/endpoint_inventory/component_inventory.py` |
| `src/adss/fleet_console.py` | `src/endpoint_inventory/investigation_view.py` |
| `src/adss/fleet_endpoints.py` | `src/endpoint_inventory/model_endpoints.py` |
| `src/adss/fleet_history.py` | `src/endpoint_inventory/snapshot_history.py` |
| `src/adss/fleet_local.py` | `src/endpoint_inventory/macos_collection.py` |
| `src/adss/fleet_risk.py` | `src/endpoint_inventory/risk_trends.py` |
| `src/adss/client_catalog.py` | `src/endpoint_inventory/client_catalog.py` |
| `src/adss/decision.py` | `src/decision_review/decision_records.py` |
| `src/adss/phish.py` | `src/phishing_response/mail_reports.py` |
| `src/adss/verify.py` | `src/action_verification/out_of_band.py` |
| `src/adss/spend.py` | `src/action_verification/budget_ledger.py` |
| `src/adss/verify_command.py` | `src/action_verification/verification_command.py` |
| `src/adss/auditai.py` | `src/development_review/code_audit.py` |
| `src/adss/mraudit.py` | `src/development_review/merge_request_audit.py` |
| `src/adss/gitlab.py` | `src/development_review/gitlab_adapter.py` |
| `src/adss/mr_audit_command.py` | `src/development_review/merge_request_command.py` |
| `src/adss/prgate.py` | `src/development_review/change_checks.py` |
| `src/adss/codestd.py` | `src/development_review/coding_standard.py` |
| `src/adss/design.py` | `src/development_review/design_review.py` |
| `src/adss/proto.py` | `src/development_review/prototype_checks.py` |
| `src/adss/repository_history.py` | `src/development_review/repository_history.py` |
| `src/adss/scan.py` | `src/component_trust/component_scan.py` |
| `src/adss/modelfile.py` | `src/component_trust/model_file_scan.py` |
| `src/adss/install.py` | `src/component_trust/quarantined_install.py` |
| `src/adss/registry.py` | `src/component_trust/artifact_registry.py` |
| `src/adss/packages.py` | `src/component_trust/package_fetch.py` |
| `src/adss/admission.py` | `src/agent_assessment/external_agent_review.py` |
| `src/adss/evaluate.py` | `src/agent_assessment/scanner_accuracy.py` |
| `src/adss/redteam.py` | `src/agent_assessment/safety_regression.py` |
| `src/adss/modelgw.py` | `src/model_gateway/model_routing.py` |
| `src/adss/session.py` | `src/model_gateway/conversation_sessions.py` |
| `src/adss/gwlog.py` | `src/model_gateway/gateway_log_import.py` |
| `src/adss/gate.py` | `src/tool_gateway/call_gateway.py` |
| `src/adss/mcphub.py` | `src/tool_gateway/shared_mcp_gateway.py` |
| `src/adss/guard.py` | `src/content_protection/content_guard.py` |
| `src/adss/rag.py` | `src/content_protection/retrieval_access.py` |
| `src/adss/dlp.py` | `src/content_protection/data_classification.py` |
| `src/adss/intent_command.py` | `src/content_protection/intent_command.py` |
| `src/adss/secretstore.py` | `src/credential_management/credential_vault.py` |
| `src/adss/appsecrets.py` | `src/credential_management/application_key_audit.py` |
| `src/adss/secrets_command.py` | `src/credential_management/credential_command.py` |
| `src/adss/identity.py` | `src/nonhuman_identity/agent_identities.py` |
| `src/adss/offboarding.py` | `src/nonhuman_identity/offboarding.py` |
| `src/adss/sandbox.py` | `src/execution_isolation/disposable_sandbox.py` |
| `src/adss/egress.py` | `src/execution_isolation/network_egress.py` |
| `src/adss/baseline.py` | `src/configuration_checks/managed_baseline.py` |
| `src/adss/aiclient.py` | `src/configuration_checks/client_access.py` |
| `src/adss/cloudenv.py` | `src/configuration_checks/cloud_development.py` |
| `src/adss/deploy.py` | `src/configuration_checks/deployment_boundary.py` |
| `src/adss/workflow.py` | `src/configuration_checks/workflow_review.py` |
| `src/adss/gwaudit.py` | `src/configuration_checks/gateway_configuration.py` |
| `src/adss/runtime.py` | `src/configuration_checks/runtime_assessment.py` |
| `src/adss/runtime_probe.py` | `src/configuration_checks/environment_probe.py` |
| `src/adss/compose_config.py` | `src/configuration_checks/compose_environment.py` |
| `src/adss/siem.py` | `src/incident_response/event_detection.py` |
| `src/adss/triage.py` | `src/incident_response/alert_triage.py` |
| `src/adss/playbook.py` | `src/incident_response/containment.py` |
| `src/adss/insight.py` | `src/incident_response/violation_cases.py` |
| `src/adss/hook.py` | `src/coding_agent_hooks/client_events.py` |
| `src/adss/console.py` | `src/security_dashboard/read_only_console.py` |
| `src/adss/label.py` | `src/content_provenance/content_labeling.py` |
| `src/adss/cli.py` | `src/command_compat/legacy_entry.py` |
| `src/adss/__init__.py` | `src/inspection_runtime/version.py` |
| `src/adss/rules.yaml` | `src/security_policies/resources/text_security_rules.yaml` |
| `src/adss/instruction_files.json` | `src/security_policies/resources/instruction_files.json` |
| `src/adss/ai_services.yaml` | `src/security_policies/resources/ai_service_catalog.yaml` |
| `src/adss/coding_standard.yaml` | `src/development_review/resources/secure_coding_standard.yaml` |
| `src/adss/detections.yaml` | `src/incident_response/resources/event_detection_rules.yaml` |
| `src/adss/playbooks.yaml` | `src/incident_response/resources/containment_playbooks.yaml` |
| `src/adss/triage.yaml` | `src/incident_response/resources/alert_triage_policy.yaml` |
| `src/adss/probes.yaml` | `src/agent_assessment/resources/safety_regression_cases.yaml` |
| `examples/modelgw.yaml` | `examples/model-gateway.yaml` |
| `examples/mcphub.yaml` | `examples/shared-mcp-gateway.yaml` |
| `examples/gateway.yaml` | `examples/tool-call-policy.yaml` |
| `examples/litellm_adss.py` | `examples/litellm_tool_call_check.py` |
| `skills/adss-scan/` | `skills/component-scan/` |
<!-- /moved-files -->

从 `src/adss/gate.py` 拆出 `src/security_policies/trust_risk_matrix.py`、`src/security_policies/tool_call_policy.py` 和 `src/inspection_runtime/statistics.py`；从 `src/adss/guard.py` 拆出 `src/security_policies/content_inspection.py`；从 `src/adss/secretstore.py` 拆出 `src/security_policies/secret_detection.py`；从 `src/adss/proto.py` 拆出 `src/security_policies/application_source_rules.py`；从 `src/adss/modelgw.py` 拆出 `src/security_policies/model_pinning.py`；从 `src/adss/aiclient.py` 拆出 `src/security_policies/provider_catalog.py`；从 `src/adss/shadow.py` 拆出 `src/security_policies/service_catalog.py`；从 `src/adss/install.py` 拆出 `src/component_trust/installed_components.py`；从 `src/adss/deploy.py` 拆出 `src/configuration_checks/behaviour_drift.py`。仓库的 CI 工作流 adss.yml 改名为 `.github/workflows/scan-and-publish-handbook.yml`。

## 样本

`samples/malicious/` 中的样本是惰性的：地址都使用 `.invalid` 保留域名。不要把它们装进真实的 Agent。
