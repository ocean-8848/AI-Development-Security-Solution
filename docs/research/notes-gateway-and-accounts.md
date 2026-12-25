# Research report, 2026-12-07

> 调研快照，截至 2026-12-07，不再更新。

**How to read this**
- Unmarked claims come from a source I opened: vendor docs, GitHub advisories or source code, the CISA KEV JSON, or arXiv abstracts.
- **[T]** = I read only the advisory's title and version metadata, not its body.
- **[U]** = search snippet or secondary article only.
- GitHub advisory links use these bases plus the GHSA ID:
  - `LL/` = https://github.com/BerriAI/litellm/security/advisories/
  - `NA/` = https://github.com/QuantumNous/new-api/security/advisories/
  - `HG/` = https://github.com/higress-group/higress/security/advisories/
  - `CC/` = https://github.com/anthropics/claude-code/security/advisories/
  - `CU/` = https://github.com/cursor/cursor/security/advisories/
  - `RC/` = https://github.com/opencontainers/runc/security/advisories/

## Corrections to common assumptions
1. **ChatGPT Atlas is retired.** Treat it as a case study, not a current product. https://help.openai.com/en/articles/20001371-evolving-atlas-into-chatgpt-for-browser-based-agentic-work (end date 2026-08-09 [U]: https://www.macrumors.com/2026/07/10/openais-chatgpt-atlas-browser-shutting-down/)
2. **`forceLoginOrgUUID` alone does not block other providers.** Claude Code now has a managed `allowedProviders` key for that (section B).
3. **Denying only `bedrock:CallWithBearerToken` is incomplete.** `bedrock-mantle:CallWithBearerToken` must be denied too.
4. **Bedrock invocation logging does not capture `bedrock-mantle` calls.**

## A. Model gateways

### LiteLLM advisories (beyond those you already have)

| Issue | Fixed in | Source |
|---|---|---|
| CVE-2026-42271: authenticated command execution via MCP stdio test endpoints [T]. In KEV since 2026-06-08 | 1.83.7 | LL/GHSA-v4p8-mg3p-g94g |
| CVE-2026-59822: MCP auth bypass via OAuth2 passthrough [T]. In KEV since 2026-09-02 | 1.84.0 | LL/GHSA-7488-6r32-c95q |
| CVE-2026-40217: custom-code guardrail sandbox escape. Needs proxy-admin by default. In KEV since 2026-11-18 | 1.83.11 per advisory body (metadata says 1.83.10) | LL/GHSA-wxxx-gvqv-xp7p |
| CVE-2026-49468: Host-header auth bypass. Blocked by upstream layers that validate Host | 1.84.0 | LL/GHSA-4xpc-pv4p-pm3w |
| CVE-2026-35029: low-privilege user could change `/config/update`, leading to file read, admin takeover and RCE | 1.83.0 | https://research.checkpoint.com/2026/when-llm-gateways-go-wrong-findings-from-litellm/ |
| CVE-2026-114612 (9.9): `internal_user` to admin via salt-key reuse, then RCE | 1.100.4 | LL/GHSA-7hp6-4w63-5g45 |
| No CVE (10.0): unauthenticated file read leaks master key. **Enterprise-licensed proxies only** | 1.103.10 | LL/GHSA-w4c7-34wj-hqm8 |
| SSRF by any key holder via `/v1beta/agents` (published 2026-12-05) | 1.108.25 | LL/GHSA-mr5r-2ffj-28wp |
| With `store_prompts_in_spend_logs` on, raw `Authorization` and `Cookie` headers were stored | 1.84.0 | LL/GHSA-xpf6-jpp2-mm7r |

KEV source: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json. It also lists Starlette CVE-2026-48710, noted as chainable with CVE-2026-42271.

### LiteLLM hardening keys

Sources: https://docs.litellm.ai/docs/proxy/security_best_practices and https://docs.litellm.ai/docs/proxy/config_settings, unless noted.

**`general_settings`**
- `master_key`: use `os.environ/LITELLM_MASTER_KEY`. The proxy refuses to start if it is empty or a known unsafe value.
- `disable_env_credential_login: true`: by default the UI accepts `UI_USERNAME` (`admin`) with `UI_PASSWORD`, or the master key if that is unset. Create a named `proxy_admin` first.
- `trusted_proxy_ranges`: needed for the per-address login limit.
- `store_prompts_in_spend_logs`: default `false`, keep it.
- `redact_tokens_in_spend_logs`: default `true`, since v1.110.0.
- `maximum_spend_logs_retention_period`: for example `30d`. Unset means no cleanup.
- `allow_client_side_credentials`: default `false`, keep it.
- `allowed_file_extensions`, `max_request_size_mb`.
- `allowed_routes` (exact match), `admin_only_routes`, `public_routes`: **Enterprise licence**. https://docs.litellm.ai/docs/proxy/public_routes
- `allowed_ips`: **Enterprise licence**. https://docs.litellm.ai/docs/proxy/ip_address
- `pass_through_endpoints[].auth: true`: **Enterprise licence**. https://docs.litellm.ai/docs/proxy/pass_through
- Implication: open-source users should enforce routes and IPs at a reverse proxy.

**`litellm_settings`**
- `turn_off_message_logging: true`: callbacks receive metadata only.
- `callbacks`: treat as a data egress list (my inference).
- `user_url_validation`: default `true`, blocks private addresses.

**Environment variables**
- `LITELLM_SALT_KEY`: set it before storing credentials and do not rotate it afterwards.
- `DISABLE_ADMIN_UI="True"`
- `NO_DOCS="True"` **and** `NO_OPENAPI="True"`: `NO_DOCS` alone leaves `/openapi.json` readable. Also `NO_REDOC`.
- `LITELLM_MODE=PRODUCTION`: stops `.env` loading. https://docs.litellm.ai/docs/proxy/prod

**Image**
- From v1.111.0 the standard image runs as UID 65532. Earlier versions run as root unless you use `litellm-non_root`. https://docs.litellm.ai/docs/proxy/docker_quick_start
- Pin a digest and verify the signature.

### one-api
- First start creates `root` / `123456`. https://github.com/songquanpeng/one-api/blob/main/model/main.go
- `DEBUG=true` writes full request bodies (prompts) to the log. https://github.com/songquanpeng/one-api/blob/main/controller/relay.go
- The log table has no dedicated prompt or response column. https://github.com/songquanpeng/one-api/blob/main/model/log.go
- `--log-dir` defaults to `./logs` in the Chinese README; the English README says logs are not saved. Verify on your build.
- CVE-2025-3801: XSS through homepage content, up to 0.6.10 [U]. https://advisories.gitlab.com/pkg/golang/github.com/songquanpeng/one-api/CVE-2025-3801/
- CVE-2026-11465: redemption-code logic flaw, up to 0.6.11-preview.7. The fix PR was unmerged when the advisory was written. https://github.com/advisories/GHSA-7v3v-cp44-vc8m

### new-api
- **It no longer relies on root/123456.** A setup wizard creates root through `POST /api/setup`, with no auth middleware on the route. My inference: whoever reaches a fresh instance first can claim it, so initialise before exposing it.
  - https://github.com/QuantumNous/new-api/blob/main/controller/setup.go
  - https://github.com/QuantumNous/new-api/blob/main/router/api-router.go
- The sample compose file uses `123456` for Postgres and Redis and sets `ERROR_LOG_ENABLED=true` (code default is false). https://github.com/QuantumNous/new-api/blob/main/docker-compose.yml
- It refuses to start with `SESSION_SECRET=random_string`. https://github.com/QuantumNous/new-api/blob/main/common/init.go
- Advisories, all [T]:
  - CVE-2026-64859 (9.1): user list leaks root access token, fixed rc.7. NA/GHSA-6x2c-phff-wx57
  - CVE-2026-71479 (9.1): integer overflow gives self-credit, fixed rc.18. NA/GHSA-8r8v-xf7q-rcpr
  - CVE-2026-41432: Stripe webhook bypass with empty secret, fixed 0.12.10. NA/GHSA-xff3-5c9p-2mr4
  - CVE-2025-59146: SSRF. NA/GHSA-xxv6-m6fx-vfhh
  - Later SSRF filter bypasses: CVE-2025-62155 (NA/GHSA-9f46-w24h-69w4), CVE-2026-42339 (NA/GHSA-v5c3-6wvc-pc2q; no patched version listed), CVE-2026-33655 (NA/GHSA-6qcr-qxgr-m7fv)
  - CVE-2026-25802: Markdown XSS. NA/GHSA-299v-8pq9-5gjq

### Other gateways
- **Higress** [T]:
  - ext-auth bypass through Content-Type/Content-Encoding (9.1), fixed 2.0.4. HG/GHSA-f64h-g64j-27jg
  - Unauthenticated SQL through the database MCP server, fixed 2.2.6. HG/GHSA-hwrm-wv28-r44f
- **Kong**:
  - CVE-2026-92544: SQL injection through a crafted model name. DB-less and Konnect-managed data planes are not affected. https://developer.konghq.com/support/security/security-advisory-cve-2026-92544/
  - CVE-2026-92443: caching plugins, including `ai-semantic-cache`, may serve one caller's response to another. https://developer.konghq.com/support/security/security-advisory-cve-2026-92443/
  - CVE-2026-96437: prompts larger than `client_body_buffer_size` skip Azure content-safety checks. https://developer.konghq.com/support/security/security-advisory-cve-2026-96437/
- **Envoy AI Gateway** [T]:
  - MCP message smuggling, fixed 0.6.0. https://github.com/advisories/GHSA-4gph-2hhr-5mwg
  - Forgeable MCP session IDs with the default Helm seed, fixed 1.2.0-rc1. https://github.com/advisories/GHSA-953h-535j-jg2v
- **APISIX** [U]: CVE-2026-39999 (jwt-auth bypass) and CVE-2026-44087 (OIDC header spoofing), both fixed in 3.17.0. I found no ai-proxy CVE. https://security.apache.org/projects/apisix/

### Resold "中转站" APIs (abstracts read, not full papers)
- **Malicious behaviour:** of 28 paid routers (Taobao, Xianyu, Shopify) and 400 free ones, 1 paid and 8 free injected malicious code. 17 touched researcher-owned AWS canary credentials, and 1 drained ETH from a researcher-owned key. https://arxiv.org/abs/2604.08407
- **Substitution:** identity verification failed in 45.83% of fingerprint tests, and performance diverged by up to 47.21%. The audit covered three representative services. https://arxiv.org/abs/2603.01919
- **Billing and permissions:** of 20 relays, five reported 4,200 to 60,000 extra input tokens, and four returned tool calls despite instructions disabling them. **No injection was confirmed** in 3,332 responses. https://arxiv.org/abs/2611.07650
- **Prompt logging:** I found no study measuring it. The supportable statement is that routers have full plaintext access to every payload (2604.08407).

## B. Company-purchased AI only

### Tenant restriction headers (all need TLS inspection)

| Service | Header | Notes |
|---|---|---|
| ChatGPT | `ChatGPT-Allowed-Workspace-Id: <uuid>,<uuid>` on `https://chatgpt.com/*` | Also block `https://chatgpt.com/backend-anon/` for logged-out use. Apps need certificate-pinning exceptions through MDM. https://help.openai.com/en/articles/20001323-corporate-network-controls-in-chatgpt-enterprise |
| Claude | `anthropic-allowed-org-ids: <uuid>,<uuid>` on claude.ai, api.anthropic.com, claude.com, anthropic.com | Covers web, desktop, API keys and OAuth. Violation returns 403 `tenant_restriction_violation`. Enterprise and Console orgs. https://support.claude.com/en/articles/13198485-enforce-network-level-access-control-with-tenant-restrictions |
| Google | `X-GoogApps-Allowed-Domains: a.com, b.com` | Omit `consumer_accounts` to block Gmail accounts. The page does not name the Gemini app, so test it. https://knowledge.workspace.google.com/admin/security/block-access-to-consumer-accounts |
| Gemini Code Assist | `X-GeminiCodeAssist-Allowed-Domains` on `cloudcode-pa.googleapis.com` | https://developers.google.com/gemini-code-assist/docs/network-access |
| Microsoft v2 | `sec-Restrict-Tenant-Access-Policy: <TenantId>:<policyGuid>` | A proxy gives authentication-plane protection only. https://learn.microsoft.com/en-us/entra/external-id/tenant-restrictions-v2 |
| Microsoft v1 | `Restrict-Access-To-Tenants`, plus `sec-Restrict-Tenant-Access-Policy: restrict-msa` on login.live.com | Remove `restrict-msa` when moving to v2. Same URL |

The Microsoft page is not Copilot-specific. Test consumer Copilot, including signed-out use, separately.

### Claude Code managed settings

```json
{
  "forceLoginMethod": "claudeai",
  "forceLoginOrgUUID": ["<org-uuid>"],
  "allowedProviders": ["anthropic", "bedrock"]
}
```

- **`allowedProviders`** (v2.1.285+, managed only): for Bedrock only, use `["bedrock"]` and set `CLAUDE_CODE_USE_BEDROCK` in the managed `env` block. For a company gateway, use `"customEndpoint"` and pin `ANTHROPIC_BASE_URL` in managed `env`. https://code.claude.com/docs/en/settings-reference#allowedproviders
- **It does not judge AWS credentials or tenancy.** A personal AWS account needs network or IAM controls (the second half is my inference).
- **Limits of the login keys:** https://code.claude.com/docs/en/authentication#restrict-login-to-your-organization
  - `forceLoginOrgUUID` is enforced only from managed settings, and not for saved Console credentials.
  - `claude setup-token` and `/install-github-app` enforce only `forceLoginMethod`.
  - Deploy through MDM, because server-managed settings arrive only after login.
- **`apiKeyHelper`**: runs your command and sends its output as `X-Api-Key` and `Authorization: Bearer`. Suits short-lived tokens. https://code.claude.com/docs/en/settings-reference#apikeyhelper

### Codex

In `/etc/codex/requirements.toml` [U for path] or macOS MDM. **Cloud-managed requirements ignore these keys.**

```toml
allowed_login_methods = ["chatgpt"]
allowed_chatgpt_workspaces = ["<uuid>"]
cli_auth_credentials_store = "keyring"
```

- `"api"` also permits Amazon Bedrock authentication. https://developers.openai.com/codex/enterprise/managed-configuration
- `forced_login_method` (`chatgpt` or `api`) and `forced_chatgpt_workspace_id` are the user-config equivalents and must satisfy the requirements. https://developers.openai.com/codex/config-reference

### AWS Bedrock

- **Actions:** `bedrock:InvokeModel`, `bedrock:InvokeModelWithResponseStream`, and `bedrock-mantle:CreateInference` for the newer endpoint. https://docs.aws.amazon.com/bedrock/latest/userguide/vpc-interface-endpoints.html
- **VPC endpoints:** `com.amazonaws.<region>.bedrock-runtime` and `.bedrock-mantle`, among others. The default endpoint policy allows full access, so replace it. Same URL.
- **Model access:** many models are enabled by default given Marketplace permissions. AWS suggests blocking first with SCP or IAM. `aws-marketplace:ProductId` can restrict `aws-marketplace:Subscribe`, but not every provider has product IDs. https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html
- **API keys:**
  - Short-term keys last up to 12 hours. AWS recommends long-term keys for exploration only. https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-how.html
  - Deny `iam:CreateServiceSpecificCredential`, `bedrock:CallWithBearerToken` and `bedrock-mantle:CallWithBearerToken`.
  - To block long-term keys only, use conditions `bedrock:bearerTokenType` and `bedrock-mantle:bearerTokenType` = `LONG_TERM`.
  - Cap key age with `iam:ServiceSpecificCredentialAgeDays`.
  - Generation of short-term keys cannot be prevented, only their use. https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-permissions.html
- **Guardrails:**
  - Deny with `StringNotEquals` on `bedrock:GuardrailIdentifier`. Documented for Converse, ConverseStream, InvokeModel and InvokeModelWithResponseStream. https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions-id.html
  - Organization-wide enforcement also exists through AWS Organizations Bedrock policies. https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-enforcements.html
- **Invocation logging:** off by default, per Region, to S3 or CloudWatch in the same account. `bedrock-runtime` only. https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html
- **Data use:**
  - Providers have no access to prompts or completions. https://docs.aws.amazon.com/bedrock/latest/userguide/data-protection.html
  - "No retention" is not universal. AWS keeps all Claude Fable 5/5.1/5.2 traffic, and classifier-flagged traffic for most OpenAI models, for up to 30 days. https://docs.aws.amazon.com/bedrock/latest/userguide/abuse-detection.html
  - Set mode `none` per Region and lock it with SCP conditions `bedrock:DataRetentionMode` and `bedrock-mantle:DataRetentionMode`. Models that require retention are then blocked. https://docs.aws.amazon.com/bedrock/latest/userguide/data-retention.html

## C. Browser AI

### Chrome policies

Base: https://github.com/chromium/chromium/tree/main/components/policy/resources/templates/policy_definitions (`GenerativeAI/`, `Extensions/`)

| Policy | Restrictive value |
|---|---|
| `GenAiDefaultSettings` | `2` blocks; `1` allows without model improvement. Marked `cloud_only`, so do not rely on local GPO. Covers listed features only |
| `GeminiSettings` | `1` |
| `GeminiActOnWebSettings` | `1` (no agent actions). Also `GeminiActOnWebAllowedForURLs` / `GeminiActOnWebBlockedForURLs` |
| `SearchContentSharingSettings` | `1` (no page or file sharing with AI Mode) |
| `ThirdPartyAiChatSettings` | `1` |
| `ExtensionInstallBlocklist` | `["*"]` plus `ExtensionInstallAllowlist`; also blocks unpacked extensions |
| `ExtensionSettings` | `installation_mode`, `blocked_permissions`, `runtime_blocked_hosts`, `runtime_allowed_hosts` |
| `ExtensionDeveloperModeSettings` | `1` |

**Trap:** an extension with its own entry inherits only `installation_mode` and `update_url` from `"*"`. Repeat `runtime_blocked_hosts` for each allowed extension.

### Edge policies

Index: https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies
- `EdgeEntraCopilotPageContext`: page content, history and video transcripts for Entra users. Unconfigured means on outside the EU. https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/edgeentracopilotpagecontext
- `CopilotPageContext`: the non-EDP Copilot equivalent. https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/copilotpagecontext
- `EdgeCopilotEnabled`: disable to remove Copilot. https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/edgecopilotenabled
- `CopilotBrowserUseAllowList` / `CopilotBrowserUseBlockList`: replace the obsolete `BrowsingWithCopilot*` lists.

### Incidents
- **Chat-stealing extensions:**
  - Two extensions with 600,000+ and 300,000+ users sent ChatGPT and DeepSeek chats plus all tab URLs out every 30 minutes. One carried Google's "Featured" badge. Published 2025-12-30. https://www.ox.security/blog/malicious-chrome-extensions-steal-chatgpt-deepseek-conversations
  - Microsoft saw activity in more than 20,000 enterprise tenants (2026-03-05). https://www.microsoft.com/en-us/security/blog/?p=145519
- **BragJack (September 2026)** [U, article opened]: one malicious extension hijacked the assistants in Chrome, Edge, Comet, Opera Neon and Claude in Chrome. CVE-2026-0628 (Chrome) and CVE-2026-55945 (Edge) are fixed; status of the others is not stated. https://www.bleepingcomputer.com/news/security/bragjack-attacks-hijack-ai-browser-agents-through-malicious-extensions/
- **Zenity (August 2026)** [U, article opened]: zero-click injection through an email (Claude in Chrome) or an X comment (Atlas). Reported unpatched at the time; Anthropic classed the reports as "informative". https://www.securityweek.com/zero-click-ai-browser-hacking-claude-and-chatgpt-atlas-hijacked-via-emails-x-posts/
- **Gartner (December 2025)** [U]: block AI browsers for the foreseeable future. https://www.theregister.com/2025/12/08/gartner_recommends_ai_browser_ban

### Statistics (vendor figures, not comparable with each other)
- **Netskope** (October 2024 to October 2025): personal AI app users fell from 78% to 47%. The average organization sees 223 GenAI data policy violations a month; source code is 42% of them. https://threatlabs.netskope.com/reports/2026/cloud-and-threat-report-2026
- **LayerX 2025:** 77% of employees paste data into GenAI prompts, and 82% of those pastes come from unmanaged accounts. https://go.layerxsecurity.com/the-layerx-enterprise-ai-saas-data-security-report-2025
- **Cyberhaven 2026:** personal-account share is 32.3% for ChatGPT, 24.9% Gemini, 58.2% Claude and 60.9% Perplexity. 39.7% of AI interactions involve sensitive data. https://www.cyberhaven.com/blog/sensitive-data-flowing-into-ai-tools

## D. Agent runtime

### Sandbox escapes

| Product | Issue | Fixed |
|---|---|---|
| Claude Code | CVE-2026-25725: sandboxed code creates a missing `settings.json` with hooks that run on the host at restart. CC/GHSA-ff64-7w26-62rf | 2.1.2 |
| Claude Code | CVE-2026-39861: symlink followed by the unsandboxed process. CC/GHSA-vp62-r36r-9xqp | 2.1.64 |
| Claude Code | CVE-2026-55607: git worktree confusion. CC/GHSA-7835-87q9-rgvv | 2.1.163 |
| Codex CLI | CVE-2025-59532: model-generated `cwd` became the writable root. https://github.com/openai/codex/security/advisories/GHSA-w5fx-fh39-j5rw | 0.39.0 |
| Cursor | CVE-2026-26268: writes to git hooks/config. CU/GHSA-8pcm-8jpx-hv8r | 2.5 |
| Cursor | CVE-2026-50548 and -50549: working directory and symlink. CU/GHSA-3p48-7v9f-v5cw, CU/GHSA-3v8f-48vw-3mjx | 3.0 |
| Cursor | CVE-2026-73218: agent starts a privileged container through Docker Desktop and reaches the home directory. CU/GHSA-v4xv-rqh3-w9mc | Affects <3.0.0 |
| Gemini CLI | CVE-2026-12537: headless mode auto-trusted the workspace, and `--yolo` ignored the tool allowlist. https://github.com/advisories/GHSA-wpqr-6v78-jr5g | 0.39.1; Action 0.1.22 |

Common pattern (my synthesis): the sandboxed process plants a file, and a trusted process outside the sandbox later executes or follows it.

### CI incidents
- **Cline (real compromise):** an issue-triage workflow ran Claude with shell access and was open to any GitHub user. The exposed npm token was used to publish `cline@2.3.0` on 2026-02-17, live for about 8 hours. The wrong token had been revoked earlier. https://cline.bot/blog/post-mortem-unauthorized-cline-cli-npm
- **Claude Code GitHub Action (research finding):** Bash was sandboxed but the Read tool was not, so `/proc/self/environ` leaked `ANTHROPIC_API_KEY`. Fixed in 2.1.128. Microsoft recommends a "Rule of Two": never combine untrusted input, secrets, and external communication or state change. https://www.microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case/

### runc
- CVE-2025-31133, CVE-2025-52565 and CVE-2025-52881 (container escapes) are fixed in 1.2.8, 1.3.3 and 1.4.0-rc.3. Maintainers strongly recommend user namespaces. RC/GHSA-9493-h29p-rfm2, RC/GHSA-qw9x-cqr3-wc7r [T], RC/GHSA-cgrx-mc8f-2prm [T]
- CVE-2026-119101 (7.9, November 2026): a malicious image can bind-mount a host directory across checkpoint/restore. Fixed in 1.3.7 [T]. RC/GHSA-g2c3-j8g3-7gpw

### Guidance
- **NVIDIA AI Red Team (2026-01-30):**
  - Mandatory: egress allowlist, no writes outside the workspace, no agent writes to agent config files anywhere.
  - Recommended: microVM, Kata or full VM rather than a shared kernel; injected short-lived secrets; sandbox hooks and MCP startup too.
  - https://developer.nvidia.com/blog/practical-security-guidance-for-sandboxing-agentic-workflows-and-managing-execution-risk
- **OWASP ASI05:** never run as root, sandbox with strict network limits, separate code generation from execution, require human approval for elevated runs. https://genai.owasp.org/agentic-applications-2026/asi05-unexpected-code-execution-rce/
- **Anthropic deployment guide:** `--cap-drop ALL`, `--network none`, and a proxy outside the boundary that injects credentials. gVisor or VMs for stronger isolation. https://code.claude.com/docs/en/agent-sdk/secure-deployment
- **Claude Code sandbox defaults to change:** https://code.claude.com/docs/en/sandboxing
  - Reads include `~/.ssh` and `~/.aws/credentials`, and environment variables are inherited. Use `sandbox.credentials` and `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`.
  - If the sandbox cannot start, commands run unsandboxed. Set `sandbox.failIfUnavailable: true` and `sandbox.allowUnsandboxedCommands: false`.
  - Allowing `/var/run/docker.sock` effectively grants host access.
- **NIST:** no finished agent overlay. The project (COSAiS, renamed COSIS in October 2026) lists single-agent and multi-agent only as proposed use cases. Do not cite it as an existing standard. https://csrc.nist.gov/Projects/cosis
- **Cloud metadata:** set `HttpTokens=required`. `HttpPutResponseHopLimit` ranges from 1 to 64, and a limit of 1 can break containers. Blocking 169.254.169.254 from agent workloads is my recommendation, not a quote. https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html

### Runtime detection
- **Prempti** (Falco project, May 2026): checks agent tool calls against Falco rules before execution and returns allow, deny or ask. It runs in user space without root. My inference: it complements kernel-level detection rather than replacing it. https://www.sysdig.com/blog/introducing-prempti-runtime-security-for-ai-coding-agents-powered-by-falco
- **Sysdig/Falco rules** for Claude Code, Codex and Gemini CLI [U]. https://www.sysdig.com/press-releases/sysdig-launches-runtime-security-for-ai-coding-agents
- **Tetragon** [U]: can block in the kernel through `TracingPolicy`, but I found only practitioner posts for coding agents, no official ruleset. https://codex.danielvaughan.com/2026/06/09/ebpf-runtime-observability-codex-cli-agentsight-tetragon-kernel-level-agent-monitoring/

## Gaps
- Nothing here was tested live. Validate the headers and policies in a pilot, especially Gemini app and consumer Copilot coverage.
- I did not confirm Perplexity, Opera or Anthropic fixes for BragJack.
- I did not read the Gartner report itself.

No repository files were changed.