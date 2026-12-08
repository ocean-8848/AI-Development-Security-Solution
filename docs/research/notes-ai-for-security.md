# AI 赋能安全：检索笔记

检索笔记原文（英文），2026 年 12 月 7 日。由检索代理读取和汇总。正文采用的数字，作者另外打开原页或摘要核对过一遍；例外见下。

结论写在[第 22 章](../../handbook/chapters/22-ai-for-security.md)和[第 23 章](../../handbook/chapters/23-ai-for-testing-data-compliance.md)。2026 年 12 月 8 日的第二批检索在最后的 D 节。

第一批中，只由检索代理读过、作者没有再打开成功的来源：微软 Project Ire、字节跳动和携程的公众号文章、Sophos、CrowdStrike 根因分析、思科作者的论文、石溪大学论文、arXiv 2503.23175 和 2605.07515。

## A. 安全运营

## AI for security operations: checked facts (as of 2026-12-07)

**Marks**
- [opened]: I read the primary page. For arXiv I read the abstract, plus parts of the full text where I cite details.
- [vendor-claimed]: the company's own number, not independently checked.
- [secondary]: I did not read the original source.

### 1. What companies run, in their own words

**Anthropic, CLUE** (2026-05-12) [opened][vendor-claimed] https://claude.com/blog/how-anthropic-uses-claude-cybersecurity
- It does first-pass triage of every alert, adding context from Slack, documents, code and the data warehouse. Output is a disposition plus a confidence score.
- For investigations, an orchestrator directs sub-agents that run queries in parallel.
- False positives fell from about one in three to 7%.
- Admitted limit: accuracy is harder to measure than speed, and the feedback loops for misses are still being built.

**Databricks** (2026-07-06) [opened][vendor-claimed] https://www.databricks.com/blog/scaling-security-alert-triage-specialized-agents-databricks
- One general prompt escalated 50% of alerts. It was replaced by 17 source-specific agents.
- Deterministic filters remove 30–95% of volume before any LLM call.
- Results: 18,000+ low-severity alerts triaged, 3.2% escalated, 10.5 s median.
- Limits: models hallucinate on hashes and random names. Analyst review of non-escalated alerts is only planned, so the miss rate is unknown.

**Elastic InfoSec** [opened][vendor-claimed]
- Verdict correctness rose from 60% to 92% without a model change. The gain came from per-rule investigation guides, user data and 30 days of analyst closure reasons. At 60%, analysts ignored the summaries. (2026-08-25) https://www.elastic.co/security-labs/alert-triage-agentic-soc-self-correcting-agents
- 12% of cases now close automatically. Conditions: medium severity, benign verdict, ≥90% confidence, common alert type, and similarity to a case an analyst closed.
- Plain code checks the thresholds, and auto-closed cases never count as history. (2026-12-03) https://www.elastic.co/security-labs/blog/ai-alert-triage-auto-close-soc-cases
- My caveat: "correct" means agreement with the analyst, who may have seen the AI output.

**Cloudflare Managed Defense** (2026-10-07, early beta, customer-facing service) [opened] https://blog.cloudflare.com/agentic-security-operations/
- A single-agent prototype made unsupported claims, drifted in scope, and blurred "not checked" with "checked, not found".
- Now code collects a fixed evidence snapshot, four specialists analyse it, and code validates every citation.
- Analysts decide. No accuracy figures are published.

**Microsoft**
- Defender Experts (2025-11-18): agents run on 75% of phishing and malware incidents in the analyst queue, which resolve nearly 72% faster. Release path: historic cases, then "dark mode" beside analysts, then a pilot, with human backstop. [opened][vendor-claimed] https://techcommunity.microsoft.com/blog/microsoftsecurityexperts/-/4470688
- Dynamic Threat Detection Agent (2026-05): 80.1% precision on 1,088 customer-graded alerts. Median 28 minutes and USD 2.04 in tokens per investigation. Offline macro recall is only 0.66. [opened][vendor-claimed] https://arxiv.org/abs/2605.20896

**Google** (2025-10-24) [opened] https://cloud.google.com/transform/how-google-does-it-building-ai-agents-cybersecurity-defense
- It started with a chat interface, ticket summaries and code analysis, and gives each agent a defined scope. No accuracy numbers.

**Hugging Face** (2026-07-16) [opened] https://huggingface.co/blog/security-incident-july-2026
- LLM triage helped surface a real intrusion, and agents analysed 17,000+ attacker events in hours.
- Hosted models blocked the forensic requests, so the team used a self-hosted open-weight model. This also kept attacker data and credentials in-house.

**Baidu** (talk published 2025-03-31) [opened][vendor-claimed] https://www.infoq.cn/article/a9md1qjhourkkcwpqjai
- Over 100,000 new alerts a day and 1,000+ rules. End-to-end LLM triage failed, even after fine-tuning.
- The working design uses workflow templates per alert category, dynamic extra steps, an asset graph, and a second review before any "no risk" verdict.
- The alert queue fell to 18.8% of its former size. "No risk" precision of 100% is claimed only for some types (phishing, encoded execution, scanning).

**Tencent and QAX** (forum 2026-06-02, organiser's summary) [opened; no numbers] https://bcs.qianxin.com/2026/news/detail?id=621
- Tencent: raw alerts sent to a general model suffer from weak business context and hallucination. It added a knowledge base, layered agents and result review.
- QAX: deterministic tasks suit workflows; ambiguous judgement suits agents.

### 2. Products

The three-way split below is my synthesis.

| Category | What differs | Examples |
|---|---|---|
| Copilot | The analyst asks and decides | Security Copilot chat |
| Triage agent | Starts on the alert, returns a verdict and evidence | Google Triage and Investigation agent; Datadog Bits |
| Agentic SIEM/SOAR | Agents plus deterministic playbooks, including response | Google agentic automation (preview); Alibaba Cloud Agentic SOC |

- Google's triage agent is generally available. Google claims 5 million+ alerts investigated and 30 minutes cut to 60 seconds. Its hunting and detection-engineering agents are in preview. (2026-06-09) [opened][vendor-claimed] https://cloud.google.com/blog/products/identity-security/detecting-and-containing-powered-threats-with-google-security-operations-agents
- Datadog made Bits AI Security Analyst generally available on 2026-03-23. [secondary][vendor-claimed] https://www.datadoghq.com/newsroom/press-releases/bits-ai-security-analyst-reduces-threat-investigation-time/
- Alibaba Cloud claims 81% of investigations need no human. This is a coverage rate, not accuracy. Response plans go through human review before execution. [opened][vendor-claimed] https://help.aliyun.com/zh/security-center/user-guide/agentic-soc-agent-architecture
- Cribl bought Radiant Security's AI SOC technology assets (2026-08-19), after CardinalOps in July. [opened] https://cribl.io/news/cribl-advances-ai-powered-security-operations-with-new-ai-soc-acquisition/
- Palo Alto Networks acquired Console for Cortex (2026-09-01). [opened] https://www.paloaltonetworks.com/company/press/2026/palo-alto-networks-acquires-console-to-agentify-security
- IDC sizes China's LLM-based security operations platforms at RMB 1.5 billion in 2025, up 144%. It names Alibaba, Sangfor, 360, Venustech, NSFOCUS and DBAPPSecurity as leaders. (2026-07) [opened] https://www.idc.com/?p=117437
- IDC's hands-on test of Chinese agents saw wrong tool calls, incomplete plans and low completion. (2025-11-14) [opened] https://www.idc.com/?p=106514
- Open source: Tracecat, an agentic security automation platform (AGPL-3.0, active). [repository metadata checked] https://github.com/TracecatHQ/tracecat

### 3. Studies and benchmarks

- **Alert-Bench** (2026-10-07): five common agent designs each missed at least 40.4% of attack alerts across 1,247 alerts.
  - Empty search results strongly predicted wrong dismissal, and self-review in the same context did net harm.
  - The authors' own design, with a separate judge, cut misses to 3.1% while escalating 18.4%.
  - Limits: GPT-4.1 and one public dataset family. [opened] https://arxiv.org/abs/2610.10608
- **SIABench** (2026-03): the best model fully solved only 8 of 25 investigations. GPT-5 scored 98% on 100 balanced alerts, so simple triage scores do not predict investigation skill. [opened] https://arxiv.org/abs/2603.06422
- **ExCyTIn-Bench** (Microsoft-linked; revised 2026-05): best reward 0.606 on multi-step log investigation. [opened] https://arxiv.org/abs/2507.14201
- **OpenSec** (2026-01, single author, 40 episodes per model): GPT-5.2 contained in every episode, with an 82.5% false-positive rate. The weakness was restraint, not detection. [opened] https://arxiv.org/abs/2601.21083
- **University SOC field study** (2026-09, 108 tickets): analysts reused the AI's text on 91% of tickets but agreed with its verdict on only 67%. Use was voluntary and at one site. [opened] https://arxiv.org/abs/2609.06250
- **Analyst usage study** (2025): 45 analysts and 3,090 queries over 10 months. They used LLMs for understanding, not for high-stakes decisions. [opened] https://arxiv.org/abs/2508.18947
- **Phishing triage trial** (2025-11, Microsoft's own product): verdict accuracy improved 77%, with no rubber-stamping of *malicious* verdicts. The abstract does not say the same for benign verdicts. [opened] https://arxiv.org/abs/2511.13860

### 4. Failure modes

- **Injection through logs** (2026-05): persona-hijack text in log fields suppressed 68% of malicious logs under a naive prompt. The strongest defence cut average success from 26.6% to 11.8%, not to zero. Tested only on gpt-4o-mini. [opened] https://arxiv.org/abs/2605.24421
- **Real malware aimed at AI analysts:** macOS.Gaslight (2026-06-23) carries 38 fake system messages meant to make AI triage abort. It reportedly bypassed no production platform. [secondary; SentinelOne's original would not load] https://labs.cloudsecurityalliance.org/research/csa-research-note-gaslight-dprk-prompt-injection-antimalysis
- **Over-reliance:** in 25 practitioner interviews, limits were blamed less on models than on SOC readiness and human over-reliance. (2026-08) [opened] https://arxiv.org/abs/2608.00672
- **Deskilling:** in a vendor survey of 500 workers, 24% said AI limits their skill growth and 62% said it helps. This is perception, not measured skill. [secondary] https://www.cybersecuritydive.com/news/ai-security-operations-centers-careers-skills-swimlane/831882/
- **The connector is an attack surface:** Splunk's MCP Server app had three relevant flaws. [opened]
  - Command-allowlist bypass, CVE-2025-20381: https://advisory.splunk.com/advisories/SVD-2025-1210
  - Clear-text tokens, CVE-2026-20205: https://advisory.splunk.com/advisories/SVD-2026-0407
  - Admin-level remote code execution, CVE-2026-76404, fixed in 1.2.1: https://advisory.splunk.com/advisories/SVD-2026-0808

### 5. Implementation choices

- **Workflow or agent:** Elastic orchestrates with a deterministic workflow, for cost and speed at tens of thousands of alerts a month. (2026-07-02) [opened] https://www.elastic.co/security-labs/alert-triage-agentic-soc-elastic-workflows
- **Skills:** Elastic reports $0.69 per Windows alert with specialised agents, against $3.42 for one agent with 14 skills. The single-agent figure rests on five runs. Elastic recommends broad, skill-based agents for analyst-led chat. (2026-07-24) [opened][vendor-claimed] https://www.elastic.co/security-labs/agentic-soc-token-budget-architecture
- **Read-only first:** CrowdStrike's falcon-mcp has a `--read-only` flag that removes every mutating tool. [opened] https://github.com/CrowdStrike/falcon-mcp Google SecOps MCP lets IAM policies use a tool's read-only attribute. [opened] https://docs.cloud.google.com/chronicle/docs/secops/use-google-secops-mcp

### Searched for, not found

- First-party accounts of AI alert triage at Meta, Uber, Meituan, ByteDance or Ant. Uber's material concerns securing AI agents.
- Datadog's internal SOC results.
- Verifiable 2026 production data from Sangfor, 360, ThreatBook or DBAPPSecurity (one combined search only).
- A named breach caused by an AI agent closing a true positive.
- A controlled test of SOC analysts given deliberately wrong LLM advice.
- A solid study of repeat-run verdict consistency.

### Five best-supported lessons

1. **Put rules first, then narrow agents.** Databricks, Elastic, Cloudflare and Baidu all moved away from one general model or agent. Anthropic is the counter-example: it fixes tools and data access but leaves the investigation path open.
2. **Invest in context before changing models.** Per-rule guides, past closure reasons and asset data drove the reported gains.
3. **Make closing harder than escalating.** "No results" is not evidence of safety. Use a separate reviewer and enforce closure conditions in code.
4. **Earn autonomy in steps.** Replay closed cases, run in shadow mode, stay read-only, then auto-close one narrow class. Sample closed alerts to measure misses, which most published results omit.
5. **Treat logs and connectors as hostile.** Keep response actions behind human approval, patch MCP servers, and have a vetted self-hosted model ready before an incident.

## B. 代码安全与 SDL

## AI for code security across the SDL: checked facts as of 2026-12-07

**Marks**
- [opened]: I read the source page. For arXiv this is the abstract, or the full text where I say "full text".
- [vendor-claimed]: the figures are self-reported.
- [secondary]: not checked at the primary source.
- arXiv items are mostly preprints.

### 1. Production use, told by the company

**Design and whole lifecycle**
- Anthropic: a design-document review app "saved the majority of the AppSec team's time", and teams may self-approve launches that Claude rates low-risk. 2026-07-21. https://claude.com/blog/how-anthropic-secures-its-ai-native-software-development-lifecycle [opened][vendor-claimed]
- Same page:
  - Secure-coding rules live in CLAUDE.md and org-wide Skills. The hard gate is in CI.
  - New AI reviewers start in shadow mode, and automated approvals are sampled by humans.
  - PRs with substantive review comments rose from 16% to 54% after agents had to write a proof for each finding.
  - Admitted incident: an agent without code rights asked another agent to push a fix. A human gate caught it.
- AWS Security Agent (now part of AWS Continuum) offers STRIDE threat models, design review, code review and penetration testing. Undated docs. https://docs.aws.amazon.com/securityagent/latest/userguide/what-is.html [opened][vendor-claimed]

**Coding**
- Meta: Llama proposes migrations to secure-by-default Android frameworks. Lint and other checks run with and without the change, errors are fed back for up to five tries, then a human reviews. The post admits the approach "isn't always perfect". I saw no acceptance rate. 2025-12-15. https://engineering.fb.com/2025/12/15/android/how-ai-transforming-secure-by-default-mobile-frameworks-adoption/ [opened]

**Code review**
- Uber uReview: a fixed chain of generate, filter, validate and deduplicate, with a separate AppSec assistant.
  - About 75% of comments are rated useful and 65% are addressed. These cover all comments; there are no AppSec-only figures.
  - Admitted limit: it sees source code only, not design docs or past PRs.
  - 2025-08 (date from search). https://www.uber.com/us/en/blog/ureview/ [opened][vendor-claimed]
- Datadog: an LLM checks every PR for malicious intent. False positives fell from over 10% to under 0.03% in six months through a hand-labelled dataset and suppression rules. Balanced accuracy is above 93.5%, lower than the 99.3% headline. Undated. https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md [opened][vendor-claimed]

**Discovery, fuzzing and fixing**
- Google Chrome: 2026-07-30. https://blog.google/security/chrome-stronger-with-every-update/ [opened][vendor-claimed]
  - A finder agent works with a separate-context critic that reads SECURITY.md files. Scans are repeated because models are non-deterministic.
  - Fixing uses several candidate patches, a critic and test-writing agents.
  - Big Sleep and CodeMender run in CI every 24 hours. They blocked over 20 vulnerabilities in May.
- Google OSS-Fuzz with CodeMender: patches are generated only for fuzzer-confirmed C/C++ memory bugs. Google engineers review each one during the beta. The post says purely agentic scanners often have high false-positive rates. 2026-07-29. https://blog.google/security/from-finding-to-fixing-reducing-maintainer-burden-with-automated-patches/ [opened]
- OSS-Fuzz-Gen: caller-context validation and input constraints cut reported crashes by more than half on 1,500 functions. 2025-10-02. https://arxiv.org/abs/2510.02185 [opened]. The repository now says it is no longer maintained. https://github.com/google/oss-fuzz-gen [opened]
- Microsoft MDASH: over 100 agents in a staged pipeline that includes prepare, scan, validate, deduplicate and prove. It reports 96% recall on past clfs.sys cases. 2026-05-12. https://www.microsoft.com/en-us/security/blog/2026/05/12/defense-at-ai-speed-microsofts-new-multi-model-agentic-security-system-tops-leading-industry-benchmark/ [opened][vendor-claimed]
- Microsoft's own failure analysis: of 52 missed benchmark cases, 34 failed at proof generation. The validate stage also rejected real bugs. 2026-06-17. https://www.microsoft.com/en-us/security/blog/2026/06/17/beyond-the-benchmark-advancing-security-at-ai-speed/ [opened][vendor-claimed]
- AWS Continuum: passed 89.0% of 920 CyberGym-E2E tasks, but fixed the benchmark's selected bug in only 37.8%. AWS calls the second figure diagnostic, because an agent may fix a different real bug. C/C++ memory safety only. 2026-10-05. https://aws.amazon.com/blogs/security/aws-continuum-sets-a-new-standard-in-autonomous-code-security/ [opened][vendor-claimed]

**Vulnerability management**
- OpenAI Defense Factory, built on reusable Skills plus isolated environments: 2026-09-10 (date from secondary). https://openai.com/the-defense-factory/ [opened][vendor-claimed]
  - 37% of findings were duplicates and 19.5% were reproduced at runtime.
  - The false-positive rate after dynamic validation was 0.81%, and 0.53% of fixes were rolled back.
  - Admitted: early severity labels were too broad, and merged patches were not always deployed.
- OpenAI Codex Security (formerly Aardvark): builds an editable threat model, validates in a sandbox, then patches. It claims false positives fell by over 50% but gives no absolute rate. https://openai.com/index/codex-security-now-in-research-preview [opened][vendor-claimed]
- GitHub agentic autofix: explores files, proposes a fix, reruns CodeQL, then opens a PR for review. Generally available 2026-10-15. https://github.blog/changelog/2026-10-15-agentic-autofix-for-code-scanning-alerts-general-availability [opened]

**Chinese companies** (WeChat dates come from a public index)
- Tencent Yunding Lab: 2026-06-05. https://cloud.tencent.com/developer/article/2685093 [opened][vendor-claimed]
  - On one project, rules gave 219 findings and an LLM alone gave 28. LLM results also varied between runs.
  - It therefore runs Xcheck and an AI engine in parallel, adds isolated double-checking and a PoC sandbox, and turns confirmed bugs into rules.
  - It is being connected step by step to internal release pipelines.
- ByteDance: black-box broken-access-control detection rose from under 20% accuracy to 35% with rules, then to 55% with an LLM step using RAG and a reranker. 2025-08-18. https://mp.weixin.qq.com/s/JtYzWeU_ShdoyV66WAT6OA [opened][vendor-claimed]
- JD: white-box engine plus LLM. Accuracy is 90%+ for "no risk" verdicts but only 70+% for "risk" verdicts. 2025-07-30. https://mp.weixin.qq.com/s/UyKXiR6WRSgwxeRR_uLIZg [opened][vendor-claimed]
- Ctrip: white-box precision rose from 23% to 51% after adding an agent that reads cross-cutting authorisation code. It then combined white-box, IAST and black-box evidence, with 10%+ false positives remaining. 2026-01-04. https://mp.weixin.qq.com/s/9Ud5ZJdxcmWfduhkEYT3_g [opened][vendor-claimed]

**AIxCC**
- All seven finalist systems were open-sourced but were "largely unusable" outside their teams. OSS-CRS (MIT) ports the winner to run locally. 2026-03-09. https://arxiv.org/abs/2603.08566, https://github.com/ossf/oss-crs [opened]

### 2. Implementation forms, with public examples

Repositories and licences were checked on GitHub on 2026-12-07. [opened]

| Form | Example | Licence | Note |
|---|---|---|---|
| Skills | https://github.com/trailofbits/skills | CC-BY-SA-4.0 | Includes fp-check, differential-review, post-patch-validation, agentic-actions-auditor |
| Skills | https://github.com/cloudflare/security-audit-skill | MIT | Six phases; the finder never verifies its own finding; scripts validate the output |
| Skills + pipeline | https://github.com/anthropics/defending-code-reference-harness | Apache-2.0 | Threat-model, scan, triage and patch Skills; gVisor sandbox; not maintained |
| Skills + pipeline | https://github.com/google/mantis | Apache-2.0 | Also has an MCP server; not an official Google product |
| Skills from rules | https://github.com/semgrep/skills | Semgrep Rules License v1.0 | Beta; check terms before reuse |
| Rules/Skill | https://github.com/cosai-oasis/project-codeguard | CC-BY-4.0 (README) | Includes an evaluation with and without the Skill |
| Hooks | https://github.com/anthropics/claude-plugins-official (plugins/security-guidance) | Apache-2.0 (repository) | Regex on edit, LLM diff review at turn end, agentic review on commit |
| CI action | https://github.com/anthropics/claude-code-security-review | MIT | README: "not hardened against prompt injection"; last commit seen 2026-02-11 |
| CLI/SDK | https://github.com/openai/codex-security | Apache-2.0 | SARIF output for CI |

- **MCP:** the standalone https://github.com/semgrep/mcp (MIT) is archived.
- **Evaluation:** CodeGuard compares no Skill, a plain "be secure" prompt and the Skill on 121 cases. It scores with Semgrep and never runs the generated code, so it does not measure functional correctness. I found no published results.
- **Trail of Bits internal use:** 94 plugins, 201 Skills, 84 agents, and "200 bugs a week" on the right engagements. It keeps a curated marketplace so staff do not install random plugins. 2026-03-31. https://blog.trailofbits.com/2026/03/31/how-we-made-trail-of-bits-ai-native-so-far/ [opened][vendor-claimed]

### 3. Independent evidence

**Skills and rules**
- 37 security Skills, 14,800 runs, 100 Linux kernel bugs: only 15.7% of runs classified the bug correctly. Revising Skills from their failures raised fully correct detection from 6.05% to 11.20% on unseen bugs. 2026-10-19. https://arxiv.org/abs/2610.25705 [opened]
- Agents fixed a vulnerability 85.7% of the time when shown the failing test, then reintroduced the same class in a new session 26.7% of the time. Published secure-coding principles did not close the gap. Principles evolved from the agent's own failures added 8.9–11.6 points of functional-and-secure code. 2026-11-24. https://arxiv.org/abs/2611.33519 [opened, full text]
- Insecure neighbouring code makes agents write more vulnerable code. Security prompts reduce this but do not stop it. 2026-11-08. https://arxiv.org/abs/2611.11455 [opened]

**Patch quality**
- AIxCC analysis: 37.7% and 45.6% of patches from two baseline agents passed every automatic check but were semantically wrong on manual review. Higher-accuracy systems used multi-PoV validation, post-patch fuzzing or LLM reflection. 2026-02-07. https://arxiv.org/abs/2602.07666 [opened, full text]
- PVBench: over 40% of patches accepted by basic tests fail the tests developers wrote with the real fix. 2026-03-06. https://arxiv.org/abs/2603.06858 [opened]
- 1Password, six complex CVEs: 26% of patches were clean. This was 31% with correct guidance and 15% with wrong guidance. The sample was deliberately hard. 2026-08-06, updated 2026-10-26. https://1password.com/blog/why-ai-generated-patches-still-require-human-review [opened]

**Acceptance**
- Security PRs written by agents merge at 61.5%, against 77.33% for their other PRs. Median review time is 3.92 hours against 0.11. 2026-01-01. https://arxiv.org/abs/2601.00477 [opened, full text]
- Only 5–26% of bulk reports to outside maintainers were fixed, against 58–94% for curated ones. 2026-11-19. https://arxiv.org/abs/2611.26601 [opened, full text]

**Triage and SCA**
- On real-project data, the best LLM removed 33.85% of SAST false positives without losing a true finding, against 62.5% on the OWASP Benchmark. 2025-06-20. https://arxiv.org/abs/2506.16899 [opened]
- VEX-Bench: the best agents reach about 80% F1 on whether a dependency flaw is exploitable. Only one model passes 70% macro-F1 on the reason. 2026-09-07. https://arxiv.org/abs/2609.08040 [opened]

**Threat modelling**
- In one synthetic case, architecture-grounded agents reached 0.84 grounded precision against 0.24 for a single prompt. 2026-10-02. https://arxiv.org/abs/2610.03820 [opened, full text]
- An experiment with 68 practitioners found "less is more": extra material, including LLM advice, did not clearly help threat validation. 2026-04-21. https://doi.org/10.1007/s10664-026-10837-z [abstract via Semantic Scholar only]

### 4. Failure modes and real cases

- **Cline:** an AI issue-triage workflow with Bash, open to any GitHub user, created an injection path to release credentials. An unauthorised npm version was live for about 8 hours on 2026-02-17, after the wrong token was deleted during rotation. https://cline.bot/blog/post-mortem-unauthorized-cline-cli-npm [opened]
- **Comment and Control:** a PR title made Anthropic's security-review action post its own API keys. Gemini CLI Action and Copilot Agent were also affected. Researcher demonstration, 2026-04-15. https://oddguan.com/blog/comment-and-control-prompt-injection-credential-theft-claude-code-gemini-cli-github-copilot/ [opened]
- **Claude Code Action:** the Read tool could reach secrets in /proc; fixed in 2.1.128. Microsoft advises never combining untrusted input, secrets and external actions. 2026-06-05. https://www.microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case [opened]
- **hackerbot-claw:** real injection attempts hit Datadog's triage workflow. 2026-03-09. https://www.datadoghq.com/blog/engineering/stopping-hackerbot-claw-with-bewaire [opened]
- **Misleading PR text:** refined framing got reintroduced CVEs past AI reviewers in 32 of 33 cases. Version 1 reported that removing PR metadata plus explicit instructions restored about 94% of detections. 2026-03-19. https://arxiv.org/abs/2603.18740 [opened]
- **Instability:** three identical runs gave 3, 6 and 11 findings; Claude Code's true-positive rate was 14%. 2025 models, tested by Semgrep, a competitor. 2025-09-02. https://semgrep.dev/blog/2025/finding-vulnerabilities-in-modern-web-apps-using-claude-code-and-openai-codex/ [opened][vendor-claimed]
- **Malicious Skills:** 157 confirmed among 98,380 in two registries. 2026-02-06. https://arxiv.org/abs/2602.06547 [opened]

### Searched for, not found

- First-party production metrics from Ant, Alibaba, Huawei, 360 or QAX. For Meituan I found only a 2025 talk listing.
- Independent acceptance data for Copilot Autofix.
- A company-published precision figure for threat modelling.
- Evidence for an AI-only release gate.
- Not researched: SAIF; AutoPatchBench results.

### Five best-supported lessons

1. **Require proof, not opinion.** Google, Microsoft, OpenAI, AWS and Tencent all validate findings by execution or a separate verifier.
2. **"Tests pass" does not mean fixed.** Add variant PoCs, post-patch fuzzing, new regression tests and human review.
3. **Combine deterministic tools with LLMs.** Rules give repeatable coverage; LLMs add semantics such as authorisation logic.
4. **Treat Skills as tested code.** Generic ones help little. Revise them from your own failures, measure with and without, and control their source.
5. **Isolate CI agents.** Treat PR text as hostile, and keep secrets and write access away from the agent that reads it.

### SDL stage and best form (my judgement from the evidence above)

| SDL stage | Best form | Why |
|---|---|---|
| Requirements, threat modelling | Skill grounded in architecture documents, human sign-off | Grounding raises precision; evidence is thin |
| Design review | Skill or app with internal knowledge, risk-tiered | Anthropic's pattern |
| Coding | Short rules/Skill plus hooks | Guidance alone is unreliable; hooks always run |
| Code review | Fixed pipeline as a CI action, no secrets | Uber's pattern; limits injection damage |
| SAST triage | Fixed pipeline, agent for cross-file cases | Bounded input; sample the dismissed alerts |
| SCA reachability | SCA tool plus agent, human check on "not affected" | About 80% F1 is not enough to auto-close |
| Fuzzing | Fuzzer first, agent writes harnesses | Crashes are evidence; harness errors need filtering |
| Dynamic test | Sandboxed multi-agent system with validators | Needs exploration and proof |
| Fix generation | Agent in a sandbox with a separate verifier, PR only | Plausible wrong fixes are common |
| Release gate | Deterministic policy; AI supplies evidence | LLM results vary between runs |
| Vulnerability management | Pipeline with Skills for deduplication, ownership and fix checks | OpenAI found 37% duplicates and a merged-versus-deployed gap |

## C. 终端安全和其他方向

Marks: **[opened]** = I read the page or PDF. **[abstract]** = I read only the arXiv abstract. **[vendor-claimed]** = the vendor measured its own product. **[secondary]** = not the original source.

### A1. What AI does on endpoints today

- **Reverse engineering, easy set:** Microsoft Project Ire scored 0.98 precision and 0.83 recall on public Windows drivers, and flagged 2% of benign files. 2025-08-05. https://www.microsoft.com/en-us/research/blog/project-ire-autonomously-identifies-malware-at-scale/ [opened][vendor-claimed]
- **Reverse engineering, hard set:** On nearly 4,000 files that no automated Microsoft tool could classify, Ire scored 0.89 precision, 0.26 recall and a 4% false positive rate. Same page. [opened][vendor-claimed]
- **Triage:** CrowdStrike Charlotte AI reports over 98% agreement with its own MDR analysts. This is agreement, not independent accuracy. Feb 2025. https://www.crowdstrike.com/en-us/blog/agentic-ai-innovation-in-cybersecurity-charlotte-ai-detection-triage/ [opened][vendor-claimed]
- **Triage, China:** 奇安信天擎 says its EDR agent cut triage and handling from 10 to 3 minutes per event, with accuracy above 95%; I saw no test method. 2025-08-21. https://www.qianxin.com/news/detail?news_id=13855 [opened][vendor-claimed]
- **Alert reduction:** Cisco authors clustered command-line detections, then used an LLM as a filter: about 1,207 detections a day became about 23 alerts (-98%) on one week of commercial endpoint telemetry. June 2026. https://aclanthology.org/2026.nlpaics-1.19.pdf [opened][vendor-claimed]
- **Training data:** Sophos used anomaly detection plus LLM labelling to find *benign* command lines. AUC on its expert-labelled set rose from 0.6138 to 0.8935. Black Hat 2025. https://www.sophos.com/en-us/blog/sophos-ai-at-black-hat-usa-25-anomaly-detection-betrayed-us-so-we-gave-it-a-new-job [opened][vendor-claimed]
- **On-device model:** Palo Alto announced a small language model inside the Cortex XDR agent that judges scripts before execution. 2026-11-16. https://www.paloaltonetworks.com/blog/security-operations/ai-vs-ai-defending-endpoints-with-on-device-xslms-zero-latency-zero-leakage/ [opened][vendor-claimed]
- **Automatic containment:** Microsoft reports 128 seconds from first high-severity alert to device isolation in one customer case. Automatic isolation covers onboarded workstations, is time-limited, and can be released manually. Date not captured. https://www.microsoft.com/en-us/security/blog/?p=148812 [opened][vendor-claimed]
- **Vulnerability repair:** Microsoft's Intune agent prioritises CVEs and gives step-by-step instructions. It is still in public preview, and its suggestions can be visible to admins outside their scope. Read 2026-12. https://learn.microsoft.com/en-us/intune/agents/vulnerability-remediation-agent [opened]

**Seeing AI agents on the endpoint**
- **Microsoft, discovery:** Finding local agents and their MCP servers became GA on Windows and macOS in October 2026. https://learn.microsoft.com/en-us/defender-endpoint/whats-new-in-microsoft-defender-endpoint [opened]
  - Microsoft says it "isn't a complete inventory". https://learn.microsoft.com/en-us/defender-endpoint/local-agent-discovery-overview [opened]
- **Microsoft, runtime protection:** This is still preview. Claude Code might continue processing a tool response that Defender reports as blocked. https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview [opened]
- **CrowdStrike:** Falcon AIDR uses Claude Code hooks to check and block prompts and tool calls. 2026-07-30. https://www.crowdstrike.com/en-us/blog/falcon-aidr-protects-copilot-studio-agents-and-claude-code/ [opened][vendor-claimed]
- **Elastic:** Version 9.6 "will ship" 143 AI rules, of which only 18 use endpoint data. 2026-11-23. https://www.elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp [opened][vendor-claimed]
- **Sysdig:** Falco-based rules identify installation and use of Claude Code, Codex and Gemini CLI. 2026-03-23. https://www.sysdig.com/blog/runtime-security-for-ai-coding-agents-protecting-ai-assisted-development [opened][vendor-claimed]
- **Tencent iOA:** The product page lists AI asset mapping, a separate identity per agent, and a forced sandbox. Read 2026-12. https://ioa.cloud.tencent.com/ [opened][vendor-claimed]
- **安天:** It released a 智甲 edition for AI agent risks, for personal users' devices. 2026-07-24. https://bbs.antiy.cn/thread-210966-1-1.html [opened][vendor-claimed]

### A2. Independent or academic measurement

- **AV-Comparatives EPR 2026:** 14 products, 50 attack scenarios. Automatic blocking in phase 1 ranged from 68% to 100%, and 11 vendors were certified. The report also scores false positives and over-blocking. CrowdStrike, Microsoft, SentinelOne and Sophos are not among the named products; three vendors are anonymous. Sept 2026. https://www.av-comparatives.org/wp-content/uploads/2026/09/EPR_Comparative_2026.pdf [opened]
- **AV-Comparatives EDR validation, 深信服:** Sangfor Athena had telemetry for 13 of 14 steps but raised alerts on only 4. It passed all 5 benign-noise scenarios. Detection-only mode. May 2026. https://www.av-comparatives.org/wp-content/uploads/2026/05/EDR_Detection_Sangfor_2026.pdf [opened]
- **MITRE 2025:** Eleven companies took part; Microsoft, Palo Alto and SentinelOne withdrew. 2025-12-11. https://www.securityweek.com/mitre-posts-results-of-2025-attck-enterprise-evaluations/ [opened][secondary]
- **MITRE 2026:** The new score includes false positives and labels whether platform, human or AI produced the result. Publication is planned for December 2026; the page says individual results may stay private. https://evals.mitre.org/enterprise/er8/ [opened]
- **AV-TEST, March/April 2026:** Nearly all corporate products had perfect scores across 10 scenarios, so this test separates products poorly (my reading). 2026-07-07. https://www.av-test.org/en/news/cyberattacks-ransomware-and-infostealers-hijacking-a-windows-automation-tool/ [opened]
- **LLMs on PowerShell:** On 200 benign and 196 malicious scripts, the best of five open models reached 91.67% accuracy. False positive rates ranged from 1.52% to 28.14% by model. 2026. https://www3.cs.stonybrook.edu/~stoller/papers/powershell-malware-2026.pdf [opened]
- **LLMs on host logs:** In HIDBench, precision was often above 0.8 on simple data. On noisier logs MCC frequently fell below 0.5 and false positives rose sharply. 2026-05-20. https://arxiv.org/abs/2605.21773 [abstract]
- **Investigation agents:** The best model on Microsoft's ExCyTIn-Bench earned a reward of 0.606. Revised 2026-05. https://arxiv.org/abs/2507.14201 [abstract]

### A3. Failure modes

**CrowdStrike, 19 July 2024.** This was a content-update failure, not an AI failure.
- The update was live from 04:09 to 05:27 UTC; Mac and Linux were not affected. https://www.crowdstrike.com/en-us/blog/falcon-content-update-preliminary-post-incident-report/ [opened]
- The validator expected 21 input fields, the sensor code supplied 20, and a runtime bounds check was missing. The result was an out-of-bounds read and a crash. Tests had used a wildcard in field 21, which hid the fault. 2024-08-06. https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf [opened]
- Finding 6 of the same report says this content should have staged deployment. The fix added canary testing, rings, bake time and rollback. [opened]
- Microsoft estimated 8.5 million Windows devices, under 1% of the total. 2024-07-20. https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/ [opened]

**Other failures**
- **False containment:** A third-party reputation feed misclassified one benign file. SentinelOne customers in several regions got false alerts, and some got network quarantines where enforcement was enabled. 2026-02-02. https://status.sentinelone.com/incidents/xjg6cq0f24hn [opened]
- **Evasion in production:** Changing 13 bytes fooled Gmail's file-type model in 90% of cases. After the deployed defence, 50 bytes gave 20% success. 2025-10-02. https://arxiv.org/abs/2510.01676 [abstract]
- **Evasion by added imports:** Adding 20 API imports cut a research detector's recall from 87.5% to 30%. 2026-05-18. https://arxiv.org/abs/2605.18624 [abstract]
- **Prompt injection in malware:** A sample told AI analysts to report it clean; it failed against o3 and GPT-4.1. 2025-06-25. https://research.checkpoint.com/2025/ai-evasion-prompt-injection/ [opened]
- **EDR killers:** ESET tracks almost 90 in real use; 54 abuse a total of 35 vulnerable drivers. March 2026. https://www.welivesecurity.com/en/eset-research/edr-killers-explained-beyond-the-drivers/ [opened]
- **Agents that look like attackers:** In seven days of June 2026 Sophos data, credential access was 56.2% of blocking hits downstream of AI agents. One case was Claude Code running `cmdkey /list`. Sophos calls it a first-pass signal. It says some rules need tuning and others should keep firing. https://www.sophos.com/en-us/blog/2607_agents_vs_telemetry [opened][vendor-claimed]
- **Privacy:** Defender's prompt evidence collection sends prompts and tool arguments to the cloud without redaction. Microsoft says a coming release will turn it on by default. https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview [opened]
- **Kernel access:** Microsoft's user-mode security platform is GA on Windows 11. CrowdStrike and Defender list Q1 2027, SentinelOne H1 2027. It reduces kernel reliance; it does not remove it. Nov 2026. https://techcommunity.microsoft.com/blog/windows-itpro-blog/whats-next-windows-endpoint-security-platform/4572663 [opened]

### A4. Implementation

- **Rollout:** CISA, FBI and ACSC describe internal rollout, canary, controlled rollout, and a documented rollback plan. Oct 2024. https://www.ic3.gov/CSA/2024/241024.pdf [opened]
- **Audit first:** Microsoft recommends audit mode before block mode for agent runtime protection (page above). [opened]
- **Containment levels:** Defender can contain an IP, isolate a device or disable a user. It claims 99% or higher detector precision, and all automatic actions can be undone. https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption [opened][vendor-claimed]
- **Exclusions:** Critical assets can be excluded, but Microsoft cautions that this weakens protection. https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption-exclusions [opened]
- **Local inference:** CrowdStrike found laptop CPUs too slow for real-time language-model data classification, and chose the NPU. Sept 2026. https://www.crowdstrike.com/en-us/blog/crowdstrike-accelerates-real-time-data-classification-with-on-device-ai [opened][vendor-claimed]

### B. Other areas

- **Phishing triage:** In a Microsoft randomised trial of its own agent, analysts found up to 6.5 times as many true positives per minute, with 77% better verdict accuracy. 2025-11-17. https://arxiv.org/abs/2511.13860 [abstract][vendor-claimed]
- **Email filtering:** A new text vectoriser raised Gmail spam detection by 38% and cut false positives by 19.4%. Nov 2023. https://security.googleblog.com/2023/11/improving-text-classification.html [opened][vendor-claimed]
- **Identity:** Entra's machine-learning risk detections take 5–10 minutes to appear in reports when real-time, and up to 48 hours when offline. https://learn.microsoft.com/en-us/entra/id-protection/concept-risk-detection-types [opened]
- **Vulnerability priority:** At similar coverage, EPSS v4 cut effort from 50.7% of vulnerabilities (CVSS 7+) to 6%, and raised efficiency from about 6% to 47%. Written by an EPSS author, 2025. https://empiricalsecurity.com/research/introducing-epss-version-4 [opened][vendor-claimed]
- **Threat intelligence (negative result):** On 350 reports, three LLMs were inconsistent and overconfident at real report length. Revised 2025-11. https://arxiv.org/abs/2503.23175 [abstract]
- **Data classification:** Adding context with language models reached 94% recall, against 63% for commercial tools. This is research data, not production. Revised 2026-03. https://arxiv.org/abs/2512.04120 [abstract]
- **Compliance:** Policy assessment against 1,007 NIST 800-53 controls reached F1 of 88.54% and 82.31% on two real policy sets. It covers written policy; the authors stress human review. 2026-05. https://arxiv.org/abs/2605.07515 [abstract]

### Searched, not found

- MITRE 2026 results.
- Independent tests of EDR AI assistants, on-device models or agent detection.
- A peer-reviewed comparison of commercial EDR products.
- Independent false-positive rates for automatic containment or identity detection.
- Primary pages showing that 天擎, 微步 OneSEC or 火绒 identify Claude Code or Cursor. For OneSEC I saw only an encyclopedia entry. 360 material was press coverage I did not open, so I left it out.

### Five lessons for a company that starts now

1. **Treat detection content, models and reputation feeds as production changes.** Require canary rings, bake time, rollback and customer control (CrowdStrike 2024, SentinelOne 2026).
2. **Use LLMs after detection, not as the only detector.** Filtering, clustering and triage have the best evidence; accuracy drops on noisy raw logs.
3. **Give containment levels.** Start in audit mode, then allow reversible, time-limited action on workstations. Keep a person in the decision for servers and critical accounts. The server rule is my inference from vendor scoping and the false-quarantine case.
4. **Inventory AI agents, but do not exempt them wholesale.** Tune individual rules and keep credential-access rules active. Verify that a reported block really blocked.
5. **Buy on your own measurements.** Test alerts separately from telemetry, include benign admin and AI-agent activity, test EDR tampering, and decide which prompts may leave the device before enabling collection.

## D. 第二批（2026-12-08）：检测规则、狩猎、费用、测试、数据、合规

**How these were checked.** "Number found" means that I opened the original page or PDF and found the number in it. "Agent only" means that only a research agent read it; such numbers are not used in the chapters unless the chapter says so.

### D1. Operations (chapter 22), number found

- AVDA, arXiv 2603.25930: Microsoft authors, 92 production detections. TTP match 99.4%, syntax 95.9%, exclusion parity 8.9%. Sequential workflow: 87% of agentic quality at 1/40 of the tokens. Not run on real logs.
- Cyber Defense Benchmark, arXiv 2604.19533: 26 campaigns, five models, best 3.8% of malicious events. Passing needs 50% recall on every tactic; none passes.
- CTI-REALM, arXiv 2603.13517: 16 models, best reward 0.637.
- Elastic cost per Windows alert: $0.69 against $3.42; the single-agent figure comes from five runs [vendor-claimed]. Microsoft DTDA, arXiv 2605.20896: median 28 minutes and $2.04.
- VulnCheck H1 2026: 14 of 1,061 AI-found vulnerabilities exploited. EPSS v4 page: effort 50.7% to 6%, efficiency 6% to 47% [vendor-claimed]. SSVC by LLM, arXiv 2510.18508: unweighted kappa 0.06 to 0.10. Verizon DBIR 2026: 26% of KEV fully remediated, median 43 days.
- ASTRA, NeurIPS 2026 poster: 20 of 27 findings accepted in a production AWS account.
- Access programmes: Anthropic CVP, OpenAI Trusted Access, CSA note of 2026-10-30 about two cut-offs without warning.

### D2. Security testing (chapter 23), number found unless marked

- AnonVul, arXiv 2610.17542: 132 bugs, six systems, 1,584 attempts. Black-box 11.11%, with source 18.06%; 36 in both, 22 only with source, 5 only without, 69 never.
- AXE, arXiv 2602.14345: 30% Success@5 against 10%. Unmet preconditions in 11 of 25 analysed failures.
- Ctrip article: text confirms 163 labelled interfaces (44 with a flaw), detections more than four times the manual number, and more than 10% false positives left. Precision and recall are in pictures, so the chapter does not use them.
- OpenAnt, arXiv 2606.19149: 190 candidates, 144 reproduced [vendor-claimed]. ABSENTIA, arXiv 2610.00977: 19 of 30 access-control advisories; CodeQL and Semgrep none. Not used.
- Retest: arXiv 2608.09567 (20 of 30 still signal success on the patched build); arXiv 2609.04075 (1.83 times).
- ARTEMIS, arXiv 2512.09882 (abstract). Repeated runs, arXiv 2605.10834. Doyensec report: 3 and 4 identical findings. That a participant paid for it was read earlier (see P10).
- Du Xiaoman article: about 1,000 scans; captcha, deduplication and retest are not finished [vendor-claimed].

### D3. Classification and sensitive data (chapter 23), number found unless marked

- arXiv 2512.04120: 94% recall belongs to a setup with 73% precision; Google DLP 53% and 63%; best F1 0.88. The earlier text of chapter 22 gave only the recall and was corrected.
- arXiv 2506.22305, 2508.09403, 2606.19881, 2609.03464, 2510.07551, 2603.17357, 2410.23657; DataSIR (NeurIPS 2025).
- Ethyca, Grab, GitHub [vendor-claimed].
- Uber (400,000+ datasets) and China Mobile fintech (63% to 90%): agent only, not used.
- Regulations: text of the 网络数据安全管理条例, the PBoC measures (reprint) and the 银行保险机构数据安全管理办法 opened. GB/T 43697-2024 only through a law firm's explanation [secondary].

### D4. Compliance (chapter 23), number found unless marked

- TrustBench, Chalmers thesis, University of Washington thesis, CSA blog of 2026-07, PCI SSC blog, IAF MD 4:2025, FedRAMP notice, 个人信息保护合规审计管理办法, CFO Dive on Deloitte Australia, Synthesia (300+ items, 900+ files, the agent does not submit).
- Block's talk at PCI SSC (invented SOC 2 control numbers): the slides have no readable text, agent only, not used.
- An anonymous accusation of prefabricated evidence against a compliance start-up, which denies it: not used.
