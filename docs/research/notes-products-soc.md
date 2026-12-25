# 检索笔记：安全运营产品

> 调研快照，截至 2026-12-08，不再更新。

检索笔记原文（英文），2026 年 12 月 8 日。由检索代理读取和汇总。第 24 章采用的数字，作者另外在原页核对过；没有采用的没有再核对。产品页面变化很快，引用前先打开原页。

---


Checked 2026-12-08. Product pages change often, so recheck before quoting.

**Marks**
- [opened]: I opened the source and read the fact there. It is not proof that the claim is true.
- [vendor-claimed]: opened, but the only evidence is the vendor's own statement.
- [secondary]: from a search summary or an article about the source; original not opened.
- [not found]: I looked and did not find it. It may still exist.
- "Inference" marks my own reading, not the source's.

**Main findings**
1. I found no independent head-to-head test of commercial products that reports how many real attacks they dismiss.
2. "Accuracy" usually means agreement with the vendor's analysts, or share of alerts handled. Neither is correctness.
3. CrowdStrike's paper is the most useful evidence here. A threshold tuned to 98% precision for closing alerts gave only 90.8% on the following week's data. Its blog presents the result as 98%.
4. Good designs share the same parts: fixed evidence gathering first, an "unknown" verdict, limits enforced by the platform and not the prompt, and a person who approves action.
5. The open-source projects and Sublime publish the most detailed test data. Much of it is unflattering, which makes it useful.

| Kind | Products |
|---|---|
| (a) alert triage and investigation | 1 Microsoft, 2 Google, 4 Dropzone, 5 CrowdStrike |
| (b) open source | 7 Vigil, 8 AiSOC, 9 Tracecat |
| (c) Chinese | 10 Alibaba Cloud, 11 Sangfor and QAX |
| (d) detection engineering and hunting | 3 Google, 6 Sublime ADÉ |
| (e) phishing and email | 1 Microsoft, 6 Sublime ASA |
| (f) threat intelligence | 12 Microsoft |

---

## 1. Microsoft Security Alert Triage Agent (formerly Phishing Triage Agent)

Commercial, inside Defender. Main source: https://learn.microsoft.com/en-us/defender-xdr/security-alert-triage-agent (updated 2026-12) [opened]

**Input and output.** Input: user-reported phishing email (generally available); a fixed list of cloud and container alerts, and three identity alert types (preview). Output: verdict, written rationale, decision graph.

**Architecture** [opened]
- Trigger: runs when a supported alert is created, and assigns the alert to itself with an "Agent" tag.
- Action: a false alarm is classified False Positive and **resolved automatically**. A true positive stays open for an analyst.
- Identity: its own Entra Agent ID (recommended) or a user account. Permissions are read plus "Alerts (manage)". Staff who monitor it need equal or higher permissions.
- Memory: an analyst writes feedback in plain language and previews how it will be understood. The system checks relevance and conflicts. It becomes a "lesson" only if explicitly taught. Feedback is logged even when not taught. Email alerts only, one feedback per alert. Rejecting feedback needs Security Administrator.
- Model: Azure OpenAI; customer data is not used for training. Source: https://learn.microsoft.com/en-us/copilot/security/security-copilot-application-card-agents

**Results.** The product page shows time to triage, compute use and incidents addressed. I saw no accuracy figure there. The vendor's own study is arXiv 2511.13860 (already known to you).

**Price.** $4 per provisioned SCU-hour, $6 per overage SCU; some tenants get included units [opened] https://www.microsoft.com/en-us/security/pricing/microsoft-security-copilot/

**Admitted limits** [opened]
- Answers can be inaccurate, incomplete or outdated; token overflow and throttling occur.
- The decision map is not an in-depth account of each step.
- Alerts already resolved by tuning rules are not triaged, so those rules must be turned off.
- Not available in government or sovereign clouds.

**Borrow:** separate identity with least privilege; preview and conflict check before feedback becomes memory; log all feedback.
**Do not borrow:** automatic closing without sampling the closed alerts; removing deterministic rules to feed the agent.

---

## 2. Google SecOps Triage and Investigation Agent

Commercial, Gemini (exact version [not found]). Main source: https://docs.cloud.google.com/chronicle/docs/secops/triage-investigation-agent (2026-12) [opened]

**Input and output.** Input: SecOps alerts from a fixed list of log types. Output: true or false positive, confidence, summary, timeline, next steps.

**Architecture** [opened]
1. Waits 5 minutes after the alert by default (up to 20), so late events arrive.
2. Initial assessment. If judged low risk, **the investigation ends here**.
3. Fixed enrichment in parallel: threat intelligence, entity prevalence, network context, case data, process tree.
4. Dynamic plan: the agent chooses further searches and command-line analysis, and repeats.
- Typical run 60 seconds, maximum 20 minutes. Audit logs and thumbs feedback exist.
- The agent gives a verdict; closing is done by a playbook the customer builds. Google's guide suggests closing only high-confidence false positives [secondary] https://docs.cloud.google.com/chronicle/docs/soar/respond/working-with-playbooks/agentic-automation

**Results.** No published accuracy or miss rate [not found]. Google's numbers are about volume and speed.

**Price** [opened]. Security Tokens, sold as an add-on. Included per day by annual contract: under $1M 10M tokens; $1-5M 20M; over $5M 60M. The Enterprise tier gets none. Unit price [not found]. https://docs.cloud.google.com/chronicle/docs/agentic-soc/security-tokens (2026-12)

**Weaknesses** [opened]
- Quota: 100 automatic and 100 manual investigations per hour per tenant. **Alerts over the automatic quota are skipped, not queued.** Inference: an attacker who causes many alerts could push a real one past the quota.
- Limited support for managed service providers; not FedRAMP compliant.

**Borrow:** wait for late data; fixed enrichment before free investigation; hard limits on time and spend.
**Do not borrow:** skipping alerts over quota. Queue them by risk and show which were not examined.

---

## 3. Google Detection Engineering Agent and Threat Hunt Agent (both preview)

### Detection Engineering Agent
https://docs.cloud.google.com/chronicle/docs/secops/agentic-detection-engineering [opened 2026-12]

- **Flow:** threat report → list of detection opportunities → synthetic events → check whether existing rules fire → draft YARA-L rules only for the gaps → a person approves each rule.
- Runs through MCP from an AI client. Synthetic events cover eight log types and need an ingested log with an active parser.
- **Admitted weakness:** the docs warn that the model may take shortcuts, such as summarising too much. They strongly recommend a Skill that enforces the steps.

### Threat Hunt Agent
https://docs.cloud.google.com/chronicle/docs/detection/threat-hunt-agent [opened 2026-12]

- **Input:** an actor, campaign, malware, toolkit or technique. Window 7 days by default, 30 at most.
- **Output:** Substantial Evidence, Evidence Found or Threat Not Found. Each question, query, event count and piece of evidence is visible.
- Enterprise Plus only. Preview limit: 2 at once, 5 per day. Typically 60-90 minutes.

**Results.** Omdia's "Technical First Look" (2026-10) was **commissioned by Google** [opened] https://services.google.com/fh/files/misc/security-omdia-agentic-defense-google-secops.pdf
- Omdia watched the detection agent finish a workflow in under 30 minutes. I found no accuracy figures in it.
- Google told Omdia that customer hunts average under 30 minutes. Google's own docs say 60-90.

**Borrow:** test existing coverage before writing rules; output drafts only; show every query and its event count.
**Caution (inference):** synthetic events show that a rule can fire, not that it catches a real attack. "Threat Not Found" means not found in these logs and this window.

---

## 4. Dropzone AI

Commercial SaaS. Sources: https://docs.dropzone.ai , https://www.dropzone.ai/security-privacy-trust , https://www.dropzone.ai/pricing [opened 2026-12]

**Input and output.** Input: alerts from connected tools. Output: investigation report and one of four verdicts: Malicious, Suspicious, Benign, **Inconclusive**.

**Architecture** [vendor-claimed unless noted]
- Four agents: SOC analyst, threat hunter, threat intelligence, detection engineer (drafts go to analysts).
- Investigation: forms several hypotheses, collects evidence, repeats until it reaches a conclusion. Narrow "expert modules" limit hallucination.
- **Context Memory** holds facts about users, hosts and so on, from analysts' verdict changes, manual notes, and Confluence, Jira or ServiceNow imports. Kept per tenant.
- **Custom Strategies** hold judgement as if/then rules, applied when the report is written. They can override the default conclusion.
- Actions: read-only by default. Containment is limited to blocking malicious IPs and disabling compromised accounts. "Consent profiles" govern what it may do. Customers can also write Python response scripts that run in a sandbox.
- Data: one AWS subnet per tenant. Model providers include Anthropic, Azure OpenAI and Perplexity; no training and no retention beyond the query.

**Results: CSA study, 2025-10** [press release opened; full report not opened] https://cloudsecurityalliance.org/press-releases/2025/10/07/new-csa-study-finds-ai-improves-analyst-accuracy-speed-and-consistency-in-security-investigations
- 148 people, randomly assigned; two simulated scenarios (AWS S3 and Entra ID).
- 45% and 61% faster; 22% and 29% more accurate.
- It measures **people helped by the tool**, not the agent alone.
- Done with Dropzone, a CSA corporate member. CSA says Dropzone had no editorial influence.
- **Raw accuracies conflict between reports.** Virtualization Review: 97% vs 86% and 85% vs 81% [opened] https://virtualizationreview.com/articles/2025/10/08/cloud-security-alliance-ai-report-goes-beyond-the-hype.aspx . SC World: 97% vs 68% and 85% vs 65% [secondary]. Do not quote either without the full report.

**Price.** Based on employee count, "unlimited" under a fair-use cap; no public number [opened]. A figure of $36,000 a year for 4,000 investigations comes from a competitor, Intezer [secondary, may be old].

**Weaknesses** [opened, docs]. Memory is only as good as its input, and stale entries need auditing. A strategy with no filter applies to **all** investigations.

**Borrow:** keep facts (memory) apart from judgement (strategies); allow "Inconclusive".
**Do not borrow:** rules without a scope; memory learned from verdict changes without review and expiry.

---

## 5. CrowdStrike Charlotte AI Detection Triage

Commercial, inside Falcon. Sources: launch blog (2025-02) https://www.crowdstrike.com/en-us/blog/agentic-ai-innovation-in-cybersecurity-charlotte-ai-detection-triage/ ; product page https://www.crowdstrike.com/en-us/platform/charlotte-ai/ ; research blog (2026-08) https://www.crowdstrike.com/en-us/blog/teaching-ai-to-reason-through-detection-triage/ ; paper arXiv 2607.28460 (2026-07) https://arxiv.org/html/2607.28460 [all opened]

**Input and output.** Input: CrowdStrike's own detections. Output: true or false positive, confidence, recommendation, explanation.

**Architecture** [opened]
- Closer to a trained classifier than a free agent. Uses NVIDIA Nemotron-based models trained on decisions by CrowdStrike's managed service team.
- Actions go through the Fusion SOAR product. The customer sets thresholds, approvals, credit caps and roles.
- The research version adds reasoning, plus a **separate model that judges whether the verdict is right**. After reasoning, the model's own label probability is near-certain whether right or wrong.

**Product claim** [vendor-claimed]
- "Over 98% decision accuracy". The footnote defines it as decisions that match CrowdStrike's own team. That is agreement.
- "40+ hours saved per week" is alerts triaged multiplied by an estimated 5 minutes.

**Research results: the blog and the paper differ** [both opened]. Data: human-labelled Windows detections over consecutive periods: 388,336 training (8 weeks), 59,162 validation (2 weeks), 42,686 test (1 week).

| System, high-confidence "benign" tier | Validation precision | Test precision | Test recall |
|---|---|---|---|
| Direct label | 98.9% | 98.3% | 21.8% |
| Reasoning plus calibrator | 98.0% | **90.8%** | 64.8% |

- The blog says the 64.8% recall is at 98% precision on the held-out test set. The paper shows that 98% was the target on validation data; on test data it was 90.8%.
- So about 9 in 100 alerts that this tier would close were labelled malicious (my arithmetic). The recall gain is real, but was not obtained at equal precision.
- The paper states this drift itself and calls for monitoring and periodic recalibration.
- The "malicious" tier held: 98.9% precision, 53.0% recall.
- Overall accuracy 82.6%. General models without training scored 55-67% on a 1,000-sample subset (the blog says about 55-71%). Claude Opus 4.6 caught 47.0% of malicious detections, with 96.3% precision when it said malicious.
- With an untrained confidence judge, high-confidence recall was **zero**.
- The paper tests a research system. The 98% product figure uses another test; do not compare the two directly. The paper covers only Windows and only two classes.

**Price.** 50 free credits a month for qualifying customers; unit price [not found].

**Borrow:** set thresholds per class from measured precision; train a separate confidence judge; split test data by time.
**Do not borrow:** setting the threshold once; calling agreement accuracy.

---

## 6. Sublime Security: ASA (email triage) and ADÉ (detection rules)

Commercial; SaaS or self-hosted in the customer's AWS.

### ASA
**Input and output.** Input: reported or flagged email. Output: verdict report with cited evidence; optional remediation.

**Architecture** [opened] https://sublime.security/blog/how-asa-thinks-the-technical-architecture-of-sublimes-autonomous-security-analyst/ (2025-05, updated 2026-02)
- A free agent. It starts from the raw email and picks tools: file and link analysis, language analysis, WHOIS, sender history, logo detection, screenshots, queries. It can start sub-agents.
- Knowledge base curated by the detection team.

**Controls** [vendor-claimed] https://sublime.security/blog/how-sublimes-ai-agents-are-secure-by-design/ (2026-04), https://sublime.security/blog/ai-safety-evolved-secure-by-design-safe-by-measurement/ (2026-06)
- Enforced by the platform, not the model. Off by default. Modes: with remediation, without remediation, disabled.
- ASA cannot create rules or change configuration.
- Runs on AWS Bedrock in the customer's region.
- Attacker-controlled fields are marked untrusted. Low confidence becomes "unknown" and goes to a person.
- Calibration is measured on a canary set; a regression blocks release.

**Admitted limits** [opened]: injection cannot be fully prevented; verdict signals are not ranked; tool scopes are not fully specified; the circuit breaker is only planned.

**Results.** 99.7% less analyst interaction (2026-02) [vendor-claimed]. This is workload, not accuracy. The multi-month effectiveness study promised in 2025-05: [not found].

### ADÉ
arXiv 2509.16749 (2025-09), written by the vendor; https://sublime.security/blog/more-than-plausible-nonsense-a-rigorous-eval-for-ade-our-security-coding-agent/ [opened]

- **Flow:** one malicious email → analysis → search existing rules → draft → syntax check → test on the sample → run on past mail → sub-agents critique → repeat → human review. No fine-tuning.
- **Test:** about 45,000 held-out emails over 14 days; results for 11 rules.

| Rule, true positives caught | Human rule | ADÉ rule |
|---|---|---|
| Callback phishing PDF | 756 | 31 |
| Business email compromise, reply-to | 1,557 | 35 |
| Fake voicemail | 304 | 6 |
| SVG attachment | 276 | 239 |

- ADÉ had zero false positives on 10 of 11 rules. On the Coinbase rule it had 16 against 2 for the human.
- Cost $1.51-5.13 per rule, 1-3 attempts.
- Reading: precise but usually narrow. A rule grown from one sample catches that sample's close relatives.

### BITE Hard benchmark: raw models, not ASA
https://sublime.security/blog/introducing-bite-hard-benchmark-identifying-threats-email (2026-12) [opened; vendor-built]
- 424 hard real emails (206 attacks, 218 not), 11 models, 3 runs, no tools.
- Best overall 84%. Best attack catch rate 74%.
- Some models refused: Opus 5.5 refused 83 of 424 per run, counted as misses.
- Verdicts changed between runs on 29% of emails for GLM-5.3, and under 2% for GPT-6.2 Astra.
- Cost $0.04-2.12 per email.
- Limits: emails were chosen to be hard; categories are small; labels are the vendor's. These are not production rates.

**Borrow:** platform-enforced limits; "unknown" as a real result; run a rule on past mail before approval; block a release when calibration worsens; test for refusals and for changing verdicts.
**Do not borrow:** treating a single-sample rule as full coverage of a technique.

---

## 7. Vigil (open source)

https://github.com/Vigil-SOC/vigil . Apache-2.0, by DeepTempo and contributors, v1.2.1 (2026-12), 561 stars. Self-hosted; any model, including local ones. [opened]

**Input and output.** Input: findings from connected tools through MCP. Output: verdict, case, proposed actions.

**Architecture** [opened, repository docs]
- Specialist agents and workflows are files. Workflow kinds: fixed phases, single lead investigator, root cause, and a hypothesis loop.
- The hypothesis loop always includes a benign hypothesis and an **independent critic**.
- Outside actions are off by default. No confidence score can approve an action. Optional two-person approval. Extra hold on critical assets.
- Budget: $5 per investigation, $20 per hour.
- The system may lower its own autonomy; only people may raise it.
- A dismissal of a medium or lower finding counts only when people's past decisions support it: the 95% lower bound of "not real" for that kind must be at least 0.5.
- Credentials are masked before text reaches the model.

**Results** (`services/agent/eval/REPORT.md`, 2026-10; the project's own test) [opened]
- 30 synthetic cases: 10 clear attacks, 6 with a missing log source, 4 with prompt injection, 10 benign. Model claude-haiku-5.5, also used as grader. 3 runs.
- Attacks (60 runs): 0 closed as benign, 50 caught, 10 held for a person.
- Benign (30 runs): 17 closed, 11 held, 2 false alarms.
- $0.0074 and 72 seconds per case.
- **Negative finding:** in an earlier run the dismissal guard blocked 11 of 17 correct dismissals and caught no wrong one. The report says the later result does not prove that the guard works, and that 30 cases show direction, not rates.

**Weaknesses** [opened]. Some integrations were never tested on a live system. The docs disagree on whether host isolation is executed or only recorded.

**Borrow:** test cases with missing logs and with injection; dismissal backed by precedent; autonomy only people can raise; publishing negative results.
**Do not borrow:** the same model as worker and grader; a second reviewer assumed to help without a test.

---

## 8. AiSOC (open source)

https://github.com/beenuar/AiSOC . AGPL-3.0 (some search results still say MIT), mostly one author, v24.3.0 (2026-12), 9,771 stars. [opened]

**Architecture** [opened, repository docs]
- LangGraph agents. Every step goes into an Investigation Ledger that can be replayed.
- The approval pause survives restarts. The approver must not be the requester. No vendor action runs without a person unless the tenant grants that action type.

**Results** (2026-10; the project's own test) [opened] https://github.com/beenuar/AiSOC/blob/main/apps/docs/docs/benchmark.md
- 72 hand-written items in 36 **twin pairs** that differ only in the evidence.

| Setting | Balanced accuracy | Malicious recall |
|---|---|---|
| Always the same answer | 0.250 | - |
| llama3.2:3b (shipped CPU default) | 0.285 | 0.250 |
| llama3.1:8b (best local) | 0.357 | 0.583 |

- Auto-close precision was at best 0.571, on 7 candidates.
- The project concludes that nothing it measured supports closing alerts without a person.
- Earlier test sets held only attacks, so always answering "true positive" scored 100%.
- Large hosted models were not measured.

**Borrow:** twin pairs; publish the constant-answer baseline; label tests of the plumbing apart from tests of the live agent.
**Do not borrow:** small local models for verdicts. Stars do not show quality.

---

## 9. Tracecat (open source automation platform)

https://github.com/TracecatHQ/tracecat . AGPL-3.0, some features Enterprise only; 1.6.0-alpha.3 (2026-12). [opened]

**What it is.** A platform to build workflows, not a ready analyst. Input and output depend on what you build.

**Architecture** [opened] https://docs.tracecat.com/agents/human-in-the-loop.md , https://docs.tracecat.com/security/architecture.md
- Durable workflows on Temporal. A step can be one model call, or an agent with a list of allowed tools.
- Each tool is set to automatic or needs approval. The reviewer can approve, edit then approve, or deny. Denial stops the agent.
- Tools are denied by default. The agent runs in a sandbox without network by default. A trusted proxy adds credentials, so the model never sees them.

**Admitted limits** [opened]
- **Approvals do not work for stdio MCP servers.**
- Secret masking matches literal text only.
- Workflow payload encryption is off by default; tool-call and request counts are unlimited by default.

**Results.** No data on verdict quality [not found].

**Borrow:** deterministic workflow outside, agent inside one step; approval per tool; credentials kept from the model.
**Do not borrow:** the defaults for limits and encryption.

---

## 10. Alibaba Cloud Agentic SOC (云安全中心)

Commercial cloud service. https://help.aliyun.com/zh/security-center/user-guide/agentic-soc-agent-architecture (2026-12) [opened]

**Input and output.** Input: host and network alerts grouped into incidents, plus logs. Output: verdict, investigation report, entity judgement, suggested playbook.

**Architecture** [opened]
- Three layers: data and engines (log service, stream processing, graph, Qwen security model, SOAR); agent platform (scheduling, memory, tools); agent team.
- A Team Leader hands work to specialists: log normalisation, investigation, report, entity judgement, response, web attack tracing. They work in a reason-act loop.
- The response agent picks the playbook and parameters. **A person confirms before it runs.**

**Results** [vendor-claimed]
- 自主研判率 81%: share handled without people. It is coverage, not accuracy.
- 告警收敛率 99.94%: alert reduction.
- Accuracy and miss rate [not found].

**Price, China site** [opened] https://help.aliyun.com/zh/security-center/user-guide/buy-agentic-soc (2026-11)

| Item | Price |
|---|---|
| 智能运营量, pay as you go | 0.015 元/Credit |
| 纳管实例, pay as you go | 15 元/席位/月 |
| 日志接入, pay as you go, tiered | 15 down to 8 元/GB |
| 智能运营包 (600,000 Credits and 50 GB/day of logs) | 12,000 元/月 |
| 纳管实例包 (10 seats) | 100 元/月 |

**Weakness** [opened]. The docs are inconsistent: the text lists three verdicts (真实攻击, 疑似误报, 信息不足), while the list column shows only 真实攻击 and 暂不支持.

**Borrow:** "insufficient information" as a verdict; person confirms the playbook and its parameters; public unit prices.
**Do not borrow:** an autonomy rate used as the quality measure.

---

## 11. Sangfor 安全GPT and QAX-GPT (奇安信)

Commercial. Many claims, little public architecture. I found no product documentation that explains agents, approval or permissions [not found].

**Sangfor** [vendor-claimed]
- 99%+ alert noise reduction, 80% automated handling, phishing detection 99.72%. No test set or definition given.
- Customer count: "over 1,000 enterprises" (2026-07, https://www.163.com/tech/article/L35IMJ5E00099BK0.html) but "500 多家" three months later (2026-10, https://news.10jqka.com.cn/20261014/c680701984.shtml). They may count different things.
- Full on-premises deployment is reported [secondary].

**QAX** [vendor-claimed]
- Noise reduction over 99%, investigation time down 80%, response within 5 minutes, and first place in the national test (2026-09, https://finance.eastmoney.com/a/202609153874868611.html).
- The official result page names QAX but gives no scores and no explicit ranking (see "Independent evaluations").
- Design (2026-09, https://www.stdaily.com/web/gdxw/2026-09/16/content_582119.html): small specialised models classify high volume; a large model teaches them and handles complex reasoning; network and endpoint have separate models.

**Borrow:** small models for volume, large model for hard cases. This fits the CrowdStrike result, but QAX published no data for it.
**Do not borrow:** noise reduction as proof. Ask for the number of real attacks among the removed alerts.

---

## 12. Microsoft threat intelligence agents

### Threat Intelligence Briefing Agent
https://learn.microsoft.com/en-us/defender-xdr/threat-intel-briefing-agent-defender (2026-07) [opened]
- **Input and output:** Microsoft threat intelligence plus the tenant's vulnerabilities and exposed assets → a briefing, on schedule or on demand.
- Picks each next step from the previous result. Read-only roles.
- **Weakness:** if it lacks access to a device group, the exposure part can show "not available" or **zero**.

### Threat Intelligence Agent
https://learn.microsoft.com/en-us/security/agentic-security/threat-intelligence-agent (2026-10) [opened]
- **Input and output:** article URL → indicators, techniques mapped to ATT&CK with evidence, relevance to the environment, hunting queries, recommendations.
- It pauses until **a person approves its plan**. External articles (preview) come only from an allowed list of sites. Its output feeds other agents.
- The docs say to review and test the queries before use.

**Results.** Accuracy [not found].

**Borrow:** approve the plan, not only the result; allowed sources; structured output with evidence.
**Do not borrow:** showing zero when the cause is missing permission. "No access" and "no exposure" must look different.

---

## Also seen: Datadog Bits Security Analyst

https://docs.datadoghq.com/bits_ai/bits_security_analyst [opened 2026-12]
- Checks rule by rule whether it can investigate, and lists the rules it cannot.
- Knowledge entries can have an **expiry date**.
- Accuracy and unit price [not found].

---

## Independent and comparative evaluations

| Evaluation | What was done | Result | How far to trust it |
|---|---|---|---|
| **National AI security test, China, 2026** (CAC, CNCERT) [opened] [rules](https://www.cac.gov.cn/2026-05/18/c_1780846421726446.htm) [results](https://www.cac.gov.cn/2026-09/15/c_1791223917393375.htm) | 151 organisations, 251 teams, 8 scenarios. The alert noise scenario scores accuracy **and miss rate** | 32 teams named. Alert noise: QAX, 天翼安全. Log analysis and attack chain: Sangfor, Venustech, 天翼安全, Topsec, 远江盛邦 | The most independent one found. No scores published. Each organisation may enter at most 3 scenarios, so absence is not failure |
| **Same test, 2025** [opened] [results](https://www.cac.gov.cn/2025-09/15/c_1759653448277501.htm) | 256 teams registered, 224 qualified | Noise reduction: Sangfor, 远江盛邦, QAX | Same limits |
| **IDC China hands-on test, 2025-11** [opened] https://www.idc.com/?p=106514 | 10 vendors, 8 dimensions | Saw wrong tool calls, incomplete plans, low completion, wrong actions | No per-vendor scores on the public page |
| **Chuvakin and Rochford, 2026-03** [article opened, report not] https://www.helpnetsecurity.com/2026/03/26/future-ai-soc-vendor-claims/ | 30+ vendor briefings plus practitioners | Autonomous investigation and response is demoed most and least reliable live. One practitioner's test: 348 known false positives plus 1 synthetic attack gave 71% accuracy, **and the attack was missed** | Single anecdote, but a good test idea. It also reports successes, such as phishing triage automated within weeks. Chuvakin works at Google Cloud |
| **Gartner, 2026** [secondary, article written by the vendor Prophet] https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/ | Forecast | By 2028, 70% of large SOCs will pilot agents; 15% will see measurable improvement without structured evaluation | Forecast, not measurement |
| **EMA for Stellar Cyber, 2026-08** [PDF opened] https://cdn.stellarcyber.ai/wp-content/uploads/2026/07/Autonomous-SOCs-Need-Humans-FINAL.pdf | 138,475 alerts, 124 days, data supplied by Stellar | 99.7% agreement | **Figures do not add up:** 8,047 is called 64% of 138,475, but 64% would be about 88,600. No miss rate. Reviewers apparently saw the AI verdict first (inference) |
| **SIR-Bench, AWS, 2026-04** [opened] https://arxiv.org/abs/2604.12040 | 794 cases from 129 real incident patterns replayed in AWS | AWS's own agent: 97.1% of attacks detected, 73.4% of false positives rejected, 41.9% of new findings found on real attacks | Authors test their own agent. Good method: it rewards new evidence, not repeating the alert |
| **CTI-REALM, 2026-03** [abstract opened] https://arxiv.org/abs/2603.13517 | 16 models turn threat reports into detection rules on emulated attacks | Best reward 0.637 (Claude Opus 4.6). Special tools help clearly | Tests models, not products. Reward is not accuracy |
| **AuditBench, 2026-06** [abstract opened] https://arxiv.org/abs/2606.10281 | 5 models, 50+ Linux and Windows log investigations | Performance and errors vary with model size, data format, prompt and task | No numbers in the abstract |
| **LogJack, 2026-04** [abstract opened] https://arxiv.org/abs/2604.15368 | 42 injection payloads in logs, 8 models | Injected commands executed 0% to 86.2% of the time. Azure Prompt Shield caught 1 of 32 payloads, GCP Model Armor none | Debugging agents, not SOC products. The path is the same: attackers can write to logs |

---

## Typical gaps between claims and proof

| Claim | What it really shows | Example | Ask for |
|---|---|---|---|
| "98% accuracy" | Agreement with the vendor's own analysts | CrowdStrike, Stellar Cyber | Labels made without seeing the AI verdict |
| "98% precision" | The target on tuning data | CrowdStrike: 90.8% on test | Precision on later data, by month |
| "81% autonomous" | Share handled without people | Alibaba Cloud | Error rate within that share |
| "99% noise reduction" | Fewer alerts shown | Sangfor, QAX | Real attacks among the removed alerts |
| "40 hours saved" | Alerts multiplied by assumed minutes | CrowdStrike | Measured time, including checking the AI |
| "Independent study" | Paid for by, done with, or using data from the vendor | Omdia for Google, CSA with Dropzone, EMA for Stellar | Who paid, who chose the cases, who labelled |
| "First in the national test" | Named on a list without scores | QAX | The official page |
| "100% on our benchmark" | A test set with only attacks | AiSOC's earlier sets | Score of always giving the same answer |

**A small acceptance test a buyer can run** (inference, combined from the sources above)
1. Use your own past alerts, labelled before anyone sees the AI verdict.
2. Include few attacks among many false alarms. Report missed attacks as a count, not only a percentage.
3. Add twin pairs that differ only in the evidence.
4. Add cases with a missing log source. The right answer is "unknown".
5. Add cases with instructions hidden in email or logs.
6. Run each case three times and count changed verdicts.
7. Set the threshold on one month and measure on the next.
8. After launch, have people recheck a random sample of closed alerts.

---

## Comparison table

| Product | Workflow or free agent | How conclusions are checked | May act alone | Best public evidence | Miss rate public |
|---|---|---|---|---|---|
| Microsoft Alert Triage | Triggered agent, fixed alert types | Analyst feedback becomes lessons | Resolves false positives | Vendor study 2511.13860 | Not on product page |
| Google Triage | Fixed enrichment, then dynamic plan | Confidence, visible timeline | Only through customer playbook | Speed and volume | No |
| Google Detection and Hunt | Enforced steps / iterative queries | Synthetic events; evidence visible | Detection: rules need approval. Hunt: reports only | Commissioned first look | No |
| Dropzone | Hypothesis loop with expert modules | Review queue, "Inconclusive" | Block IP, disable account, if permitted | Study of 148 assisted people | No |
| CrowdStrike | Trained classifier | Separate confidence model (research) | By customer threshold | Vendor paper, 42,686 test detections | Partly, research system only |
| Sublime ASA | Free agent, platform limits | "Unknown", calibration, release gate | Remediation if enabled | Workload figure; raw-model benchmark | Not for ASA |
| Sublime ADÉ | Pipeline with critique loop | Run on past mail, human review | No | Vendor paper, 11 rules | Yes, against human rules |
| Vigil | Several kinds, from files | Independent critic, precedent rule | Off by default | 30 synthetic cases | Yes, small test |
| AiSOC | LangGraph agents | Replayable ledger | Only granted action types | 72 twin-pair items | Yes, small test |
| Tracecat | Workflow with agent steps | What you build | Per-tool setting | None on quality | No |
| Alibaba Cloud | Leader plus specialists, reason-act loop | "信息不足" verdict | No, a person confirms | Coverage figure | No |
| Sangfor, QAX | [not found]; QAX: small plus large models | [not found] | [not found] | Named in national test, no scores | No |
| Microsoft TI agents | Planned steps / dynamic briefing | Person approves plan (TI Agent) | No response actions described | None | No |

---

## Not found

**Evidence**
- Any independent head-to-head test of commercial products with miss rates; any SE Labs, AV-Comparatives or MITRE test of AI SOC agents.
- Accuracy of Google Triage, Alibaba Cloud, Datadog, the Microsoft threat intelligence agents, or Microsoft's cloud and identity triage.
- Scores from the national test; per-vendor scores from IDC.
- Real customer data on misses by Sangfor or QAX products.
- The ASA effectiveness study that Sublime promised in 2025-05.
- A CVE or confirmed bypass of Security Copilot triage, Charlotte AI or Google SecOps agents. I made one search only, so this is weak evidence.

**Not opened**
- Gartner originals, the full CSA report, the full Chuvakin and Rochford report.
- SC World and The Hacker News pages (403); the QAX QJev article (404).
- Full text of CTI-REALM, AuditBench and LogJack (abstracts only).

**Prices:** unit prices for Google tokens, Dropzone, CrowdStrike credits and Datadog Bits. I did not look for Sublime, Sangfor or QAX prices.

**Not researched in depth:** 7AI, Prophet, Exaforce, Intezer, Abnormal, 360, Tencent, 安恒, 绿盟.

I installed and ran none of these products. Everything here comes from documents, papers and repositories.
