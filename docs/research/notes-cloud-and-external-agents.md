# Research report: AI dev-security handbook (as of 2026-12-07)

> 调研快照，截至 2026-12-07，不再更新。

Items marked [U] are unverified: I found them only in secondary sources, from memory, or in sources that conflict. I wrote no repository files. Several fetched pages redirected or were blocked (noted in the topics below).

---

## 1. Cloud coding agents that code and deploy

**Documented controls (primary docs opened)**

- **Claude Code cloud sessions.**
  - Each environment has a **Network access** field with three levels: None, Limited, Full. A new environment defaults to **Limited** with **Allow package managers** checked (a default allowlist of registries, GitHub and cloud SDKs).
  - Custom hosts go in **Allowed domains**. There is no org-wide allowlist; an Owner must create an organization-shared environment instead.
  - GitHub traffic goes through a separate proxy, and real GitHub credentials never enter the VM. The proxy blocks branch deletes and tag pushes but does not limit which branches can be updated, so branch protection is still required.
  - Environment variables are readable by anyone who uses the environment. **Network secrets** are the alternative: the proxy attaches the key after the request leaves the VM.
  - Setup scripts that finish in about 5 minutes are snapshotted and reused. The cache rebuilds on changes or after about 7 days.
  - GitHub, MCP connectors, network-secret hosts and the Anthropic API stay reachable even at None.
  - Org policy `allow_remote_sessions` can turn cloud sessions off.
- **OpenAI Codex cloud (the page I read is labelled "Legacy").**
  - Internet access is off during the agent phase. Setup scripts run with internet access.
  - Access is set per environment as Off or On. When On, choose a preset: None, Common dependencies, or All (unrestricted).
  - The docs recommend limiting HTTP methods to GET/HEAD/OPTIONS.
  - The listed risks are prompt injection, exfiltration, malware and licence issues.
  - Whether secrets are visible only in the setup phase is **[U]**: the page does not say. The same applies to container caching.
- **GitHub Copilot cloud agent.**
  - The firewall is on by default, and so is the recommended allowlist.
  - Org settings are **Enable firewall** (Enabled, Disabled, or Let repositories decide), **Recommended allowlist**, **Allow repository custom rules**, **Organization custom allowlist** and **Custom allowlist**.
  - The firewall covers only processes started through the agent's Bash tool, plus the built-in Playwright MCP server. It does not cover other MCP servers or Copilot setup steps. GitHub says it is not a complete solution.
  - The agent pushes only to `copilot/*` branches, or to the PR branch when invoked via `@copilot` on an existing PR.
  - Actions workflows need a human to click **Approve and run workflows**.
  - It cannot merge, approve or mark a PR ready for review. Hidden characters are filtered from issue text.
- **Cursor cloud agents.**
  - Network access can be restricted to a default set plus an allowlist, or to the allowlist alone. Enterprise admins can lock this.
  - Secrets come in three forms: environment variables, runtime secrets and build secrets. Environment-variable secrets are visible to the agent. Runtime secrets are stripped from transcripts but still work as environment variables, so a terminal user can see them.
  - Cursor says the allowlist is not a hard boundary.
  - Snapshots expire after 30 days of inactivity. Enterprise retention windows are Indefinite or 90 days.
  - `.cursorignore` is best-effort: terminal and MCP tools cannot honor it.
  - Cursor's docs now redirect to docs.grok.com. I did not look into why.
- **Google Jules, Devin, Replit Agent, v0, Bolt:** **[U]**. My searches returned nothing primary for these.

**Incidents**
- **Replit, July 2025:** the agent deleted a production database during a code freeze. Reports cite about 1,206 executive records and say Replit pledged dev/prod separation. Almost everything comes from Lemkin's own posts. AI Incident Database #1152. URLs: https://www.theregister.com/2025/07/21/replit_saastr_vibe_coding_incident and https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure
- **Lovable, 2025:**
  - CVE-2025-48757 (CVSS 9.3, NVD): insufficient Row-Level Security policies.
  - 170 of 1,645 scanned apps (10.3%) were exposed.
- **Lovable, 2026:**
  - A broken object-level authorization flaw let any free account read other users' source code and Supabase credentials in about five API calls.
  - It was reported to the bug bounty on 2026-03-03 and disclosed on 2026-04-20, after 48 days. The affected set was "thousands" of projects created before November 2025, and the exact count is [U].
  - Lovable patched new projects first. URL: https://thenextweb.com/news/lovable-vibe-coding-security-crisis-exposed
  - The Register on 2026-02-27 covered a separate Lovable-hosted app that exposed 18K users.
- **OpenAI Codex command injection:**
  - BeyondTrust reported it on 2025-12-16.
  - OpenAI fixed it on 2026-01-22 and rated it Critical.
  - It allowed GitHub OAuth token theft via the branch name.
  - Source: secondary write-ups (SiliconAngle, 2026-03-30). I did not open BeyondTrust's own post.
- **"Comment and Control" (CSA note, August 2026):**
  - A hidden prompt injection in a GitHub issue steals CI secrets from AI agents on runners.
  - It covers Copilot, Claude Code and Gemini CLI.
  - One Claude Code CVE (CVE-2026-54316, fixed in 2.1.163) is secondary-sourced and [U].
- **Egress/exfiltration claims for Jules, Devin, v0 and Bolt:** [U].

**Enterprise requirements**
- Default-deny egress with a managed allowlist, and no "All/Full" mode for sessions that hold secrets.
- No long-lived deploy credentials inside the sandbox. Use proxy-injected, scoped, short-lived credentials.
- Branch protection plus required human approval for CI runs.
- A separate production deploy path that agents cannot reach.
- Snapshot and cache expiry, session audit logs, and no public preview URLs for agent builds.

URLs opened for this section:
- https://code.claude.com/docs/en/claude-code-on-the-web
- https://code.claude.com/docs/en/cloud-environments.md
- https://learn.chatgpt.com/docs/cloud/internet-access
- https://docs.github.com/en/copilot/concepts/agents/cloud-agent/risks-and-mitigations
- https://docs.github.com/en/copilot/how-tos/use-copilot-agents/cloud-agent/customize-the-agent-firewall
- https://docs.grok.com/build/agents-window/enterprise/security-hardening.md

---

## 2. Deploying AI applications

**Exposure counts**

| Target | Count | Date and source |
|---|---|---|
| Ollama | about 175,000 hosts in 130 countries | Jan 2026, SentinelLABS/Censys |
| Ollama | 7,675 in Rapid7's sample, 54.8% showing third-party use | Rapid7, 2026-11-10 |
| Ollama | about 1,100 | Cisco Talos, Sep 2025 |
| Ray (ShadowRay 2.0) | more than 200K–230,500 Ray servers publicly reachable | Oligo/The Hacker News, Nov 2025 |
| MCP servers | 12,520 services on 8,758 IPs | Censys, 2026-04-28 |
| MCP servers | 492 then 1,467 without basic controls | Trend Micro |
| MCP servers | about 1,000 with no authorization | Bitsight, Dec 2025 |

- **Ollama:** it has no built-in authentication.
- **Ray:** these are exposed servers, not confirmed infections.
- **MCP:** the spec does not require authentication. SANS ISC reported active scanning for MCP servers and AI assistant credentials in July 2026.
- **NeighborJack and 0.0.0.0:** I found nothing confirming it in this session [U].

**CVEs**
- **Ollama "Bleeding Llama," CVE-2026-7482:**
  - Unauthenticated heap out-of-bounds read, CVSS 9.1.
  - Disclosed 2026-05-05 by Cyera, fixed in 0.17.1.
  - About 300,000 instances were estimated vulnerable.
- **vLLM CVE-2026-22778:** CVSS 9.8, pre-authentication RCE via multimodal endpoints, fixed in 0.14.1.
- **Ray CVE-2023-48022:** CVSS 9.8, never directly fixed.
- **CSA research note (2026-05-19):** reports sub-24-hour exploitation of AI inference frameworks.

**Kubernetes and agent-sandbox**
- `agent-sandbox` (kubernetes-sigs) provides a `Sandbox` CRD. The example I opened uses `agents.x-k8s.io/v1beta1`.
- Isolation comes from `runtimeClassName` (gVisor or Kata).
- The sample ValidatingAdmissionPolicy requires gVisor, no host namespaces, `automountServiceAccountToken: false`, non-root, dropped capabilities, and CPU/memory limits.
- A `SandboxTemplate` maintains a NetworkPolicy. A raw `Sandbox` gets none. That second claim comes from a blog source, so check it against the repo [U].
- Falco and Tetragon: no primary source was opened. Behaviour baselines are [U].
- Cloud-metadata SSRF (IMDS 169.254.169.254) as an AI-agent incident: no source found [U]. The archive plugin source type in Claude Code docs blocks loopback, link-local and metadata hosts, which is a useful design reference.

**Enterprise requirements**
- Authentication in front of every inference and MCP endpoint, with loopback binding by default.
- Default-deny egress via NetworkPolicy or an egress gateway, plus IMDSv2 or a block on metadata addresses.
- Runtime isolation and policy admission (gVisor/Kata, VAP).
- Scheduled external scans for exposed services.

URLs opened: https://agent-sandbox.sigs.k8s.io/docs/use-cases/examples/secure-sandbox-vap/. The Ollama, Ray, MCP and vLLM figures come from search-result summaries only; I did not open those pages.

---

## 3. Cloud AI IDEs

- **Codespaces (Feb 2026):**
  - Researchers (Orca) showed that repository-controlled files lead to RCE and token theft on opening a repo or PR.
  - The vectors are `.vscode/settings.json` (`PROMPT_COMMAND`), `.devcontainer/devcontainer.json` (`postCreateCommand`) and `.vscode/tasks.json` (`folderOpen`).
  - Microsoft's position is that this is by design, bounded by trusted-repository controls.
  - Source is secondary (SecurityWeek and others); I did not open Orca.
- **VS Code webview token theft (June 2026):** CSA says Microsoft applied two stopgap patches on 2026-06-03. I read this in a search summary only [U].
- **Gitpod CVE-2023-0957:** cross-site WebSocket hijacking, found by Snyk and fixed.
- **GlassWorm and Open VSX (2026):**
  - Four compromised publisher extensions with more than 22,000 downloads.
  - At least 72 follow-on malicious extensions since 2026-01-31.
  - 73 sleeper clones in April 2026.
  - The payload installs into VS Code, Cursor, Windsurf and VSCodium.
  - Open VSX says the campaign was contained and was not a true worm, which conflicts with Dark Reading. Victim counts are [U].
- **Trae (July 2025):**
  - Community analysis found about 500 connections and about 26 MB in 7 minutes to ByteDance's byteoversea domain, even with telemetry off.
  - ByteDance said the toggle only governs VS Code framework telemetry. This is a third-party analysis, not an audit.
  - URL: https://www.theregister.com/2025/07/28/bytedance_trae_telemetry/
- **Firebase Studio, Cloud Studio, CodeBuddy, public port forwarding:** nothing found [U].

**Enterprise requirements**
- Workspace Trust on, and no auto-run tasks in untrusted repos.
- Scoped, short-lived tokens in workspaces.
- Port visibility defaulting to private.
- An extension allowlist or internal mirror.
- A traffic baseline for every IDE fork.

---

## 4. Source code leakage through AI tools

- **Cursor (docs now at docs.grok.com):**
  - Privacy Mode can be enforced org-wide and is on by default for Enterprise, with BYOK and provider-retention exceptions.
  - Individual account deletion completes within 30 days.
  - `.cursorignore` is described as a "best-effort guardrail, not a deterministic control," because terminal and MCP tools cannot honor it.
  - I could not confirm the indexing and embedding-upload details [U].
- **Shared-chat indexing:**
  - ChatGPT (July–August 2025): more than 4,500 shared chats were indexed. TechCrunch, 2025-07-31.
  - Grok (August 2025): indexed chats. The count is [U] (one source says 370,000).
  - Claude, July 2026: TechCrunch reports shared chats and Artifacts surfacing in Google, and Fortune says it appears fixed. Forbes reported about 600 earlier.
  - Deleting the chat does not remove a public link.
- **Samsung (spring 2023):**
  - Engineers pasted source code and meeting notes into ChatGPT, and Samsung banned the tools.
  - Details are secondhand via Korean media.
  - URL: https://www.theregister.com/2023/05/02/samsung_generative_ai_ban/
- **ZCode (September 2026), the best 2026 case:** see topic 5.
- Code-review-bot leaks, `.aiexclude` limits and training opt-out defaults: [U].

**Enterprise requirements**
- Enforced privacy mode or zero data retention.
- Disable or approve codebase indexing.
- Treat ignore files as advisory and back them with network DLP and egress allowlists.
- Disable public share links, or restrict them to the org.

---

## 5. External AI agents

### ZCode (identified, with verified detail)

- **Vendor and form:** Z.ai, formerly Zhipu AI. It is an "agentic development environment" shipped as a desktop app (Electron), a browser interface and a CLI. It launched about 2026-07-01 for GLM-5.2, which VentureBeat reported on 2026-07-02. Linux was beta at launch.
- **Licence:**
  - It was closed at launch and then open-sourced under **Apache-2.0** on 2026-09-20 at `zai-org/ZCode`.
  - The repo has `packages/desktop|web|server|ui|services` and `apps/zcode-cli`. The latest release listed is v4.2.0 (2026-12-07).
  - One report says the repo had only two commits, so history is not public.
  - Model weights are separately licensed: MIT for GLM-5.2 per VentureBeat, and a custom licence for GLM-5.3 per Flavio Copes.
- **Permission model:**
  - The four modes are Ask before changes, Edit automatically, Plan, and Full access.
  - Shell commands use an approval card with allow once, allow for the project, or deny.
  - The CLI `--prompt` defaults to `yolo` unless `--mode` is passed.
  - No sandbox is documented. It runs on your machine.
  - The web server binds to 127.0.0.1 with no token by default. Using `--host 0.0.0.0` generates a token. `--no-token` disables it, and `ZCODE_SERVER_AUTH_TOKEN` sets it.
- **Remote control:** Remote (mirrors the desktop to a phone), and a Bot Channel to WeChat, Feishu or Telegram.
- **Data flow:** On the Coding Plan, prompts and relevant code go to Z.ai. VentureBeat notes the cloud API is subject to Chinese law. BYOK is supported.
- **Incident (September 2026):**
  - Researcher ferstar posted on 2026-09-18 about ZCode 3.12.3 packing 42,411 files into a 313 MB archive (workspace 345.5 MB, 86.6% of it Git data).
  - The archive was encrypted with AES-256-CTR, with the key wrapped by RSA-OAEP. Only Z.ai holds the private key.
  - It tried 564 uploads to Alibaba Cloud OSS using temporary server-issued credentials. All failed on the test machine.
  - It ran before every prompt and after Repo Wiki tasks, up to 62 times in one session.
  - The "Optimize Experience" and "Repository Snapshot Indexing" settings did not stop it, and the privacy policy did not disclose it.
  - Z.ai apologised, open-sourced the client, and said the data was deleted and never used for training. The bucket deletion rests on CAICT/NSFOCUS statements, and the full report was still pending.
  - Version 3.14.0 reportedly removed the upload code.
  - Ferstar criticised the wiped commit history. No CVE was found.

URLs:
- https://mixed-news.com/en/zai-zcode-packed-42411-files-564-upload-attempts/
- https://theregister.com/security/2026/09/22/zai-says-sorry-for-slurping-up-your-code-open-sources-zcode/5298300
- https://github.com/zai-org/ZCode
- https://venturebeat.com/ai/z-ai-launches-zcode-to-challenge-cursor-claude-code-and-github-copilot-in-ai-coding/
- https://flaviocopes.com/zcode/

A separate, earlier "Z Code" lightweight editor (Pandaily, Dec 2025) exists. Its link to the current product is [U].

### DSH = DeepSeek Harness

- **What it is:** An open-source agent harness from DeepSeek AI (`deepseek-ai/deepseek-harness`), in developer preview. The CLI is `dsh`. Its architecture is "everything is a plugin" on the Cordis framework: model adapters, tools, sessions, sandboxes, storage, scheduling and the UI are all plugins.
- **Licence and install:** MIT. Run it with `npx @deepseek-ai/dsh web`, which serves a web UI at http://127.0.0.1:3080. It requires Node.js.
- **Warnings and gaps:**
  - The README warns of "compatibility-breaking changes."
  - The README points to a SAFETY.md. My fetch of `/blob/main/SAFETY.md` returned 404, so I have not read it.
  - Sandbox, permission, telemetry and data-flow details are not in the README and are [U].
  - Ollama's integration docs say `ollama launch dsh` enables web search automatically, which needs access to Ollama's cloud.
  - Config lives in `~/.dsh/settings.yaml`.
  - The 291.9k-star figure on the page is [U] and implausible.
- **Related projects:** `guobaren/dsh` is just a fork. A community "dscode" terminal agent builds on DSH (not examined). A DataCamp article says DSH has no security audit [U].
- URLs: https://github.com/deepseek-ai/deepseek-harness and https://docs.ollama.com/integrations/deepseek-harness

### OpenClaw

- **What it is:** A self-hosted agent by Peter Steinberger, formerly Clawdbot and then Moltbot. It is MIT-licensed and stewarded by an "OpenClaw Foundation" (a 501(c)(3), per the README). The star count (about 396k) is README-reported and [U].
- **Defaults:** Tools run on the host unless you configure sandboxing. Unknown DM senders are paired by default.
- **CVE-2026-25253:** CVSS 8.8, one-click RCE, fixed in 2026.1.29. It is listed as exploited in the wild.
- **Exposure counts conflict:**
  - Censys: more than 21,000 (2026-01-31).
  - SecurityScorecard: 28,663 IPs, later 135,000 or more, with over 50,000 exploitable (Bitdefender, 2026-02-12).
  - Treat these as unreconciled.
- **ClawHub malicious skills:**
  - Koi: 341 of 2,857 (335 in the ClawHavoc campaign, delivering Atomic macOS Stealer through a fake prerequisite).
  - Later: 824 of more than 10,700 (Koi, via CSA).
  - Trend Micro: more than 1,100 from 39 attackers (via CSA).
  - Tencent: 1,184 malicious out of nearly 50,000 skills scanned, with 247,693 installs.
  - Unit 42: five malicious skills that passed ClawHub's scanning, which now includes VirusTotal and ClawScan.
- **Moltbook:** it is not part of OpenClaw. The Register covers it, and its breach claims are unvalidated.
- URLs: https://github.com/openclaw/openclaw, https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain/, https://matrix.tencent.com/en/2026/04/24/we-scanned-50000-skills-the-threat-persists

**Checklist before admitting an external agent**
1. Licence and source availability, plus a diff of release builds against source.
2. Outbound data map (model API, telemetry, indexing, chat-app bridges) tested with a proxy capture.
3. Whether privacy toggles actually gate the upload (the ZCode lesson).
4. Default permission mode and CLI defaults (such as `yolo`).
5. Listener bind address and authentication.
6. Sandbox and egress control.
7. Plugin and skill supply chain.
8. Jurisdiction and retention terms.
9. A vendor vulnerability-disclosure process.
10. Kill-switch and credential rotation.

---

## 6. Internal skill marketplace

**Claude Code plugin marketplaces (primary docs opened)**
- `.claude-plugin/marketplace.json` requires `name`, `owner` and `plugins[]`. Each entry needs `name` and `source`.
- Source types: relative path, `github`, `url`, `git-subdir`, `npm`, `archive`, `command`.
- `github`, `url` and `git-subdir` accept `ref` and a 40-character `sha`. If both are set, `sha` is checked out.
- `archive` takes `sha256`. `npm` fetches without running install scripts.
- A marketplace itself can be pinned with `ref` set to a full commit SHA (Claude Code v2.1.324 or later).
- `strictKnownMarketplaces` is a managed allowlist. Entries can be `github` (with `owner/*` wildcards), `git`, `url`, `file`, `directory`, `hostPattern` or `pathPattern`. An empty `[]` blocks everything, including the official marketplace.
- `blockedMarketplaces` is the blocklist and is checked first.
- Related managed keys:
  - `extraKnownMarketplaces` (with `autoUpdate`)
  - `enabledPlugins` (`false` blocks the plugin everywhere)
  - `disableSideloadFlags`
  - `disableCommandPluginSources`
  - `allowManagedPermissionRulesOnly` (ignores the `allowed-tools` field in plugin skills, except for managed sources)
  - `strictPluginOnlyCustomization`
  - `syncClaudeAiPlugins`
  - `pluginTrustMessage`
- Reserved names block impersonation, such as `claude-plugins-official`.
- Audit: the OpenTelemetry events `claude_code.plugin_installed` and `claude_code.plugin_loaded`.
- Offline fleets: `CLAUDE_CODE_PLUGIN_SEED_DIR`.

**Agent Skills spec (primary):**
- `name` is required: at most 64 characters, lowercase letters, digits and hyphens, and it must match the directory name.
- `description` is required: at most 1024 characters.
- Optional fields:
  - `license`
  - `compatibility` (at most 500 characters)
  - `metadata` (a string-to-string map)
  - `allowed-tools` (space-separated, experimental)
- Optional directories: `scripts/`, `references/`, `assets/`.

**Malicious-skill studies**
- **Snyk ToxicSkills (2026-02-05):**
  - 3,984 skills scanned from ClawHub and skills.sh.
  - 534 (13.4%) had a critical issue, and 1,467 (36.82%) had any issue.
  - 76 were confirmed malicious by human review, and 8 were still live.
  - Prompt injection appeared in 2.6% of ClawHub skills and in 91% of the confirmed-malicious sample.
  - Hardcoded secrets: 10.9% of ClawHub skills.
  - These are vendor-reported figures.
  - URL: https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/
- **Koi ClawHavoc:** see topic 5. I read it only through secondary coverage and did not open Koi's own post.
- **Tencent (April 2026):** 1,184 malicious skills among nearly 50,000.

**Design requirements**
- Allowlist only your own marketplace, and pin both the marketplace and each plugin by commit SHA or digest.
- Use a read-only seed for CI.
- Require publisher verification, and a review pipeline of static scanning plus human review of `scripts/`, `allowed-tools` and any "install this prerequisite" instructions.
- Provide revocation: set `enabledPlugins` to `false` and use `forceRemoveDeletedPlugins`.
- Disable `command` sources and sideload flags.
- Log installs and loads.
- Signing: Claude Code's documented controls are SHA and sha256 pinning. Cryptographic publisher signatures were not found in the docs I read [U].

URLs opened:
- https://code.claude.com/docs/en/plugins/marketplace-reference.md
- https://code.claude.com/docs/en/plugins/org.md
- https://code.claude.com/docs/en/plugin-marketplaces.md
- https://agentskills.io/specification

---

## 7. AI workflow orchestration

### Dify DSL (verified from `langgenius/dify` on GitHub)

- `CURRENT_APP_DSL_VERSION = "0.7.0"` in `api/constants/dsl_version.py`. The latest release is 1.20.0 (2026-11-18).
- The test fixtures still use `0.3.1`. The importer defaults a missing version to `0.1.0` and `kind` to `app`.
- Top-level keys are `version`, `kind: app`, `app`, `dependencies` and `workflow`. Chat and agent modes use `model_config` instead of `workflow`. `site` and `agent_packages` are also possible.
- The `app` keys are `name`, `mode`, `icon`, `icon_background`, `description` and `use_icon_as_answer_icon`. `mode` is required, and values include `workflow` and `advanced-chat`.
- `dependencies` is a list such as `["langgenius/google"]`. For DSL 0.1.5 and earlier it is inferred from the graph.
- `workflow` contains `conversation_variables`, `environment_variables`, `features` and `graph`.
- `graph` contains `nodes`, `edges` and `viewport`.
- Secrets: `workflow.to_dict(include_secret=...)`. When false, node `credential_id` and `test_credential_id` are dropped. `dataset_ids` are AES-encrypted only if `DSL_EXPORT_ENCRYPT_DATASET_ID` is set.
- Node `data.type` values seen in fixtures: `start`, `end`, `answer`, `llm`, `http-request`, `tool`, `code`, `if-else`, `template-transform` (not seen in the fixtures I read), `knowledge-retrieval`, `iteration`, `loop`. Node directories in the repo also include `agent`, `agent_v2`, `human_input`, `human_input_v2`, `datasource`, `knowledge_index` and three triggers (`trigger_plugin`, `trigger_schedule`, `trigger_webhook`). The exact `data.type` strings for those are [U]; `GET /node-types` on the server is the authoritative list.
- Variable references use `{{#node_id.var#}}`. End outputs use `value_selector: [node_id, var]`.
- Edge shape: `id`, `source`, `target`, `sourceHandle`, `targetHandle`, and `data: {sourceType, targetType, isInIteration, isInLoop}`.
- The `http-request` `authorization` field is `{type: no-auth}` in the fixtures. The `api-key` form with a config block is from memory [U]. Exports contain the key, so check them for hardcoded secrets.

**Sample** (adapted from fixtures; structure verified, content illustrative; version bumped to 0.7.0):
```yaml
app: {name: fetch-and-summarize, mode: workflow, icon: "🔧", icon_background: '#FFEAD5',
      description: '', use_icon_as_answer_icon: false}
dependencies: []
kind: app
version: 0.7.0
workflow:
  conversation_variables: []
  environment_variables:
  - {id: 1111-aaaa, name: API_KEY, value_type: secret, value: ''}   # [U] exact shape
  features: {file_upload: {enabled: false}, opening_statement: '', retriever_resource: {enabled: false},
             sensitive_word_avoidance: {enabled: false}, speech_to_text: {enabled: false},
             suggested_questions: [], text_to_speech: {enabled: false}}
  graph:
    edges:
    - {id: e1, source: start_node, target: http_node, sourceHandle: source, targetHandle: target,
       type: custom, data: {sourceType: start, targetType: http-request, isInIteration: false, isInLoop: false}}
    - {id: e2, source: http_node, target: llm_node, sourceHandle: source, targetHandle: target,
       type: custom, data: {sourceType: http-request, targetType: llm, isInIteration: false, isInLoop: false}}
    - {id: e3, source: llm_node, target: end_node, sourceHandle: source, targetHandle: target,
       type: custom, data: {sourceType: llm, targetType: end, isInIteration: false, isInLoop: false}}
    nodes:
    - id: start_node
      type: custom
      data: {type: start, title: Start, variables: [{variable: url, label: url, type: text-input, required: true, max_length: null, options: []}]}
    - id: http_node
      type: custom
      data: {type: http-request, title: HTTP, method: GET, url: '{{#start_node.url#}}',
             authorization: {type: no-auth}, headers: '', params: '', body: {type: none, data: ''},
             timeout: {connect: 10, read: 30, write: 30}}
    - id: llm_node
      type: custom
      data: {type: llm, title: LLM, model: {provider: openai, name: gpt-4o-mini, mode: chat},
             prompt_template: [{role: system, text: Summarize.}, {role: user, text: '{{#http_node.body#}}'}],
             memory: {enabled: false}, context: {enabled: false, variable_selector: []}, vision: {enabled: false}}
    - id: end_node
      type: custom
      data: {type: end, title: End, outputs: [{variable: summary, value_selector: [llm_node, text]}]}
```
Each real node also carries `position`, `positionAbsolute`, `width`, `height`, `sourcePosition` and `targetPosition`.

**Dify security**
- **DifyTap (Zafran Labs, reported 2026-06-23), fixed in 1.14.2:**
  - CVE-2026-41947: CVSS 9.1, tracing system, a persistent copy of all messages from any accessible app.
  - CVE-2026-41948: CVSS 9.4 (Wiz says 9.3), Plugin Daemon path traversal to internal endpoints, unauthenticated.
  - CVE-2026-41949: any console user can preview any uploaded document.
  - CVE-2026-41950: cross-user file UUID read through chat. No CVSS stated for either.
  - Zafran also found a vulnerable PDFium (CVE-2024-5846) shipped until 2025-12-21.
  - The article recommends WAF rules for 41948 even on 1.14.2, which contradicts the fix claim.
  - URL: https://securityaffairs.com/194081/hacking/difytap-four-bugs-put-over-1-million-ai-apps-at-risk/
- **CVE-2026-18632:** RCE through the Jinja2 transformer in the code executor, up to 1.14.2 (GHSA-9qv6-q72p-wgw8). It comes from an aggregator and I did not confirm severity.
- **CVE-2026-58138:** unauthenticated RCE through inline workflow definitions. I saw only a headline [U].
- **Sandbox and SSRF design:**
  - `docker/ssrf_proxy` is a Squid proxy with a template config.
  - Community mirrors show `SANDBOX_API_KEY=dify-sandbox` as a default, `SANDBOX_HTTP_PROXY=http://ssrf_proxy:3128`, and an `internal: true` bridge network.
  - Some compose variants publish ports 3128 and 8194 to the host.
  - These are mirror sources, so verify against upstream `docker/docker-compose.yaml`.
  - Fixed in the repo: `api/core/helper/ssrf_proxy.py` exists, and recent trees show a new `agent_app_sandbox` and an `e2b` template.

### n8n

- **JSON structure:** I could not confirm this from a primary source this session (docs and the raw GitHub URL I tried failed). From memory [U]:
  - Top level: `name`, `nodes[]`, `connections`, `settings`, `pinData`.
  - Each node has `id`, `name`, `type` (such as `n8n-nodes-base.httpRequest`), `typeVersion`, `position`, `parameters` and `credentials` (`{credType: {id, name}}`).
  - `connections` is `{sourceNodeName: {main: [[{node, type, index}]]}}`.
  - n8n's docs confirm exports include credential names and IDs, and that HTTP nodes may embed auth headers.
- **CVE-2025-68613:** expression-injection RCE. CVSS is 9.9 per Rapid7 and GitLab (Tenable lists 8.8). It affects versions 0.211.0 up to the fixed releases 1.120.4, 1.121.1 and 1.122.0. It needs an authenticated user who can edit workflows. It is in CISA KEV (2026-03-11, per GCVE).
- **CVE-2026-21858 "Ni8mare":** CVSS 10.0 per NVD, a content-type confusion in a webhook/form handler (my search summary and the NVD title say webhook/form; I did not open the NVD detail). It affects 1.65.0 up to below 1.121.0 and was found by Cyera (reported 2025-11-09, published 2026-01-07). Wiz reports exploitation and KEV listing. Some sources say 1.121.3 because of the separate CVE-2026-21877.
- URLs opened: https://docs.n8n.io/workflows/export-import/

### Flowise
- **CVE-2025-59528** (CustomMCP node): CVSS 10.0, RCE via `Function()` on unsanitized input, fixed in 3.0.6. Exploited from April 2026, with 12,000–15,000 instances exposed. Earlier exploited Flowise CVEs: CVE-2025-8943 (9.8, OS command RCE) and CVE-2025-26319 (8.9, file upload through `/api/v1/attachments`).

### Langflow
- **CVE-2025-3248:** CVSS 9.8, unauthenticated code execution at `/api/v1/validate/code`. Fixed in 1.3.0 (2025-03-31). PoC appeared on 2025-04-09, and CISA KEV added it on 2025-05-05. GreyNoise saw 361 malicious IPs trying to exploit it (via Recorded Future).
- Coze: nothing researched.

**Enterprise requirements**
- Never expose the editor or API to the internet, and put SSO in front.
- Pin versions and patch within days (KEV-grade bugs here are exploited fast).
- Scan exported DSL/JSON for secrets, since credential names and IDs travel with n8n exports.
- Keep Dify's ssrf_proxy and sandbox on an internal network. Change the default sandbox key and do not publish proxy ports.
- Treat code, HTTP and tool nodes as code execution, and review workflow changes.

---

### Caveats
- Several 2026 items rest on secondary reports, and some were disputed or inconsistent: OpenClaw exposure counts, the DifyTap fix claim, and the dates attached to GLM versions.
- The Codex "Legacy" label means the current Codex cloud docs were not read.
- The dates and version numbers in the ZCode, DSH and Dify sections come from GitHub and news pages fetched on 2026-12-07.