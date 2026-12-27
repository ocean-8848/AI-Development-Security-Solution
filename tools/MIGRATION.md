# 从旧命令迁移

0.2.0 起，旧命令 `adss` 没有了，也不再转发。除了"需要重新登记的内容"和[会影响现有部署的变化](CHANGES.md)中列出的，参数、输出和退出码不变。

升级：

1. 停止正在运行的网关和出站代理。
2. 在 `tools/` 目录运行 `uv sync`。用 `uv tool` 或 `pip` 装过旧包 `adss-tools` 时，先卸载它：名称不同，新包不会替换它。
3. 按下面的表改脚本、流水线和客户端配置中的命令。
4. 检查自己的配置文件中的路径，见"需要重新登记的内容"。
5. 逐行看[会影响现有部署的变化](CHANGES.md)。已经用过 0.2.0 早期版本的，也要做这一步。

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
| 判断退出码的脚本 | 参数不对时从 2 变为 3 | 见[退出码和报错](README.md#退出码和报错) |
| 客户端中登记的策略网关 | 不能 | 删除旧登记，按[MCP 策略网关](README.md#mcp-策略网关)重新登记，配置文件写 `examples/tool-call-policy.yaml` |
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
