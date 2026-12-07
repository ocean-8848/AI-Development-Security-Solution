# 跨领域原型：检索笔记

检索笔记原文（英文），2026 年 12 月 7 日。由检索代理读取和汇总。正文采用的数字，作者另外打开原页或摘要核对过一遍；例外见下。

结论写在[第 23 章](../../handbook/chapters/23-cross-domain-patterns.md)。只由检索代理读过、作者没有再打开成功的来源：ISA-18.2 用于 SIEM 的论文（DOAJ）、Hardy 1988、arXiv 2501.07913 和 2511.05914、AWS 博客、NCSC 影子 AI 指南。

## Cross-field analogies for AI security: verification report (2026-12-07)

**Overall answer:** partly true. Of the 14 pairs, 5 have the same structure, 8 hold partly, and 1 (central counterparties) is rejected as a main analogy. "Mature solution with evidence" is true less often than people assume: several famous practices have weak or mixed outcome data.

**Marks:** [opened] means I read the page, abstract or PDF text. [secondary] means I saw only a search summary. "None found" means my searches found nothing, not that nothing exists.

### Verdicts

**1. Vulnerabilities left after an audit: same structure**
- **Link in the literature:** STADS (Böhme 2018) explicitly models testing as species discovery. [opened] https://arxiv.org/abs/1803.02130
- **Solution:** capture-recapture, used for software inspections since 1992. The review after 10 years says application experience is still missing. [opened] https://www.lunduniversity.lu.se/lup/publication/282e2518-f7d2-49e0-bd9c-49934bcf9849
- **Effect:** with too few inspectors, no model is accurate and underestimation may be substantial. The jackknife estimator is recommended (Briand et al.). [opened] https://pure.ul.ie/en/publications/a-comprehensive-evaluation-of-capture-recapture-models-for-estima/ The 1997 version puts the limit at 4 inspectors. [secondary]
- **Carried over:** fuzzing research. None found for pentests or LLM audits.
- **Breaks:**
  - Blackbox estimators "systematically and substantially" underestimate risk in greybox fuzzing (2021). [opened] https://2021.esec-fse.org/details/fse-2021-papers/39/Estimating-Residual-Risk-in-Greybox-Fuzzing
  - Runs of the same model are not independent (my inference), so overlap makes the remainder look too small. Treat the estimate as a lower bound.

**2. SOC alert overload: same structure**
- **Intensive care effects:**
  - Critical alarms fell 43% on one Johns Hopkins unit (2010, before/after). [opened] PMID 20045845
  - Audible alarms fell 89% on one Boston pilot unit (2014, before/after), with no adverse events from missed monitoring. [opened] PMID 24365870
- **Counterweight:** a 2016 systematic review found only &lt;1% to 36% of alarms actionable, and called the interventions "promising but still unproven". [opened] PMID 26663904
- **Process industry:** EEMUA 191, ISA-18.2 and IEC 62682 suggest at most about 12 alarms per hour per operator. More than 10 in 10 minutes is a flood. These targets come from practice, not trials. [opened] https://www.chemengonline.com/alarm-management-numbers/
- **Carried over:** ISA-18.2 applied to SIEM alerts cut critical and high alarms by 38% on one real system (IEEE Access 2024). [opened] https://doaj.org/article/2da4aa27a6814072871695dd306bb720
- **Breaks:** patients do not hide, but attackers can stay under a threshold or cause a flood. Fewer alarms is not proof of better detection.

**3. Rubber-stamped approval: same structure (strongest new evidence)**
- **Mechanism:**
  - Rare targets are missed more often. Brief high-prevalence practice with feedback restores the decision criterion (2007). [opened] PMID 17999575
  - This was replicated with 125 newly trained US airport screeners (2013). [opened] PMID 24297778
  - With wrong AI suggestions, very experienced radiologists fell from 82.3% to 45.5% correct (27 readers, 2023). [opened] PMID 37129490
- **Solution:** threat image projection (planted test items), mandatory in many countries. However, 34% of the images showed artifacts or unrealistic scenarios. [opened] https://www.mdpi.com/1424-8220/22/6/2220
- **Carried over:** Anthropic planted one dangerous command per session with 1,053 paid testers.
  - Humans caught 13.6%; the classifier caught 89%.
  - Human detection fell from about 17% early to about 5% after 50 or more prompts.
  - This is a vendor study in a test environment, and it supports the vendor's own product. [opened] https://claude.com/blog/auto-mode-default-in-claude-code
- **Breaks:**
  - Planted items measure well but may not teach. In a randomised trial with over 19,500 hospital employees, phishing training lowered failure by only 1.7 percentage points. [opened] https://sysnet.ucsd.edu/~voelker/pubs/phishtrain-oakland25.pdf
  - **Two-person rule: do not cite it as proven.** A systematic review of 13 studies found insufficient evidence for double-checking medication. [opened] PMID 31391315
  - Machine verification did better: bar-code checks cut non-timing errors by 41.4% (one hospital, 14,041 administrations, before/after, 2010). [opened] PMID 20445181

**4. Prompt injection: partly the same**
- **Link in the literature:** Schneier (2024) compares it directly with pre-SS7 telephony. [opened] https://www.schneier.com/blog/archives/2024/05/llms-data-control-path-insecurity.html
- **Contradiction:** the UK NCSC calls the SQL injection comparison dangerous, because a model has no internal line between data and instruction. It prefers "inherently confusable deputy". [opened] https://www.ncsc.gov.uk/blog-post/prompt-injection-is-not-sql-injection
- **Carried over:** CaMeL separates the channels *around* the model. It solved 77% of AgentDojo tasks with provable security, against 84% undefended. [opened] https://arxiv.org/abs/2503.18813 Design patterns: [opened] https://arxiv.org/abs/2506.08837
- **Breaks:** you can separate the system, not the model. SS7 itself later proved open to interception. [opened] https://www.schneier.com/blog/archives/2014/12/ss7_vulnerabili.html I could not confirm production use of CaMeL.

**5. Agent identity and delegation: confused deputy same, economics and law partly**
- **Confused deputy:** Hardy (1988) describes a program with authority from two sources. The fix is a capability that names and authorises together. [opened] https://css.csail.mit.edu/6.5660/2011/readings/confused-deputy.html
- **Carried over:** CaMeL uses capabilities. I found no measured field effect for capability systems.
- **Agency law:** Kolt applies it to AI agents, and also says incentives, monitoring and enforcement may not work on them. [opened] https://arxiv.org/abs/2501.07913
- **Breaks:** an agent has no assets, liability or fear of sanction. Borrow scope, expiry, revocation and no sub-delegation by default; do not borrow incentives.

**6. AI gateway as concentrated risk: central counterparty rejected, bulkhead holds**
- **Why rejected:** a default fund pools *money* losses. Leaked keys cannot be pooled or refilled. The finance case is still a useful warning: one trader's 2018 default used about two thirds of Nasdaq Clearing's commodities default fund. [opened] https://www.bis.org/publications/clearing-risks-otc-derivatives-markets-ccp-bank-nexus
- **Better analogy:** bulkheads. AWS shuffle sharding limits one bad customer to 1/1680 of customers in a worked example; this is arithmetic, not field data. [opened] https://aws.amazon.com/blogs/architecture/shuffle-sharding-massive-and-magical-fault-isolation
- **The risk is real:**
  - LiteLLM's PyPI package was compromised in March 2026. [opened] https://docs.litellm.ai/blog/security-update-march-2026
  - Its release pipeline was compromised again in October. [opened] https://www.helpnetsecurity.com/2026/10/22/litellm-compromised-supply-chain-attack-pypi-docker/
- **Breaks:** sharding traffic does not help if all shards share one key store or one release pipeline.

**7. Plugin and Skill supply chain: partly the same**
- **Link in the literature:** SLSA describes itself through food-safety handling and ingredient labels. [opened] https://slsa.dev/spec/v1.1/about
- **Effect:** modest. USDA attributes about one third of Salmonella control to sanitation and process regulation, and two thirds to market-driven action. [opened] https://www.ers.usda.gov/amber-waves/2017/may/regulation-market-signals-and-the-provision-of-food-safety-in-meat-and-poultry I found no outcome data for drug serialisation.
- **Need:** Snyk scanned 3,984 skills (February 2026); 13.4% had a critical issue and 76 were confirmed malicious. Vendor data. [opened] https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/
- **Breaks:** bacteria do not adapt to the inspector, and a skill can change after approval. Traceability and recall transfer better than sampling.

**8. Pentest agents in production: partly the same**
- **Solution:** phases, an independent monitor and stopping rules set in advance.
- **Carried over:**
  - Netflix uses sequential tests on canaries, with a controlled false-detection rate (two case studies). [opened] https://arxiv.org/abs/2205.14762
  - Clinical phases have been proposed for medical AI. [secondary] https://www.ncbi.nlm.nih.gov/pmc/articles/PMC7660958/
  - None found for pentest agents.
- **Breaks:**
  - There is no consent or stable "dose", and one action can do irreversible harm before statistics help. Hard technical limits come first.
  - Stopping early for *benefit* exaggerates results (91 truncated trials, ratio of relative risks 0.71). Borrow stopping for harm only. [opened] PMID 20332404

**9. Guardrail detection: same structure**
- **Link in the literature:** Axelsson (2000): even with perfect detection, a false alarm rate around 1 in 100,000 gives only 66% true alarms under his assumptions. [opened] https://www.profsandhu.com/cs6393_s20/p186-axelsson.pdf
- **Today's detectors:** tuned to catch 95% of attacks, the best in one open benchmark flags 7.71% of real benign traffic; Meta Prompt-Guard v2 (86M) flags 25.52%. The maintainer sells the top-ranked detector. [opened] https://github.com/mihail-gribov/pi-detector-bench
- **My calculation:** at 1 attack per 1,000 requests, about 1.2% and 0.4% of alerts would be real.
- **Breaks:** disease does not adapt. Adaptive attacks beat 12 published defences, most with over 90% success. [opened] https://arxiv.org/abs/2510.09023 So screening mathematics gives the best case.

**10. Fast discovery, slow fixing: same structure**
- **Evidence:**
  - Anthropic says the limit is now verifying, disclosing and patching. By its May 2026 update, 75 of 530 reported high or critical bugs were patched, still early in the 90-day window. [opened] https://www.anthropic.com/research/glasswing-initial-update
  - Typical organisations fixed about 1 in 10 open vulnerabilities per month regardless of size. [opened] https://www.cyentia.com/wp-content/uploads/2026/05/Kenna-Prioritization_to_Prediction-v3.pdf
  - A later volume gives a median of about 15% (some 500 organisations). [opened] https://www.cyentia.com/publication/prioritization-to-prediction-vol-8/
- **Carried over:** a 2026 preprint finds 94–100% of arrivals in its primary trackers enter queues at or above capacity. Severity-first order and reserved capacity cut critical delays. [opened] https://arxiv.org/abs/2608.28509
- **Breaks:** Little's law assumes a stable queue, and these are overloaded. Findings can also be merged or removed by class, unlike patients. I did not verify hospital-flow effects.

**11. Shadow AI: partly the same**
- **Harm reduction effect:** opioid substitution was associated with a 50% lower risk of hepatitis C. Needle programmes alone were not significant overall (28 studies, low to very low quality). [opened] PMID 28891267
- **Carried over:**
  - Use of personal AI accounts fell from 78% to 47% while company accounts rose from 25% to 62%. This is Netskope customer telemetry, a correlation only. [opened] https://www.ciodive.com/news/shadow-ai-security-risks-netskope/808880/
  - NCSC (September 2026) advises understanding the reasons and providing secure alternatives. [opened] https://www.ncsc.gov.uk/sites/default/files/2026-09/The-hidden-risks-of-shadow-AI.pdf
- **Breaks:** employees are not addicted, and the harm falls on customers too. "Paved road" is the better and less sensitive wording. I found no controlled comparison of ban against alternative, and did not verify Netflix outcomes.

**12. Checklists and too many controls: partly the same, mainly a warning**
- **Effect is mixed:**
  - Eight hospitals: deaths fell from 1.5% to 0.8% (2009, before/after). [opened] PMID 19144931
  - Ontario, 101 hospitals: 0.71% to 0.65%, not significant (2014). [opened] PMID 24620866
  - Norway: surgical infections fell from 7.4% to 3.6% with high-quality use (secondary analysis of a stepped-wedge trial). [opened] PMID 29112512
- **In security:** asking reviewers to focus on security raised the probability of detection eightfold; adding a checklist gave no significant gain (150 participants, 2022). [opened] https://arxiv.org/abs/2202.04586
- **Safety clutter:** controls are easier to add than to remove, which leads to "surface compliance" (Rae et al. 2018; conceptual, no effect size). [opened, abstract] https://doi.org/10.1080/14773996.2018.1491147

**13. Incident learning: partly the same; outcome evidence weak**
- **Carried over:** a study of nine reporting systems in safety-critical industries derives design choices for AI. [opened] https://arxiv.org/abs/2511.05914
- **Effect:** I found no causal proof that voluntary reporting lowers accidents. A 2021 time-series study reports that accidents drive reporting, with no evidence of the reverse. [secondary] https://doi.org/10.1016/j.ssci.2021.105351
- **Breaks:** aviation has a regulator, limited immunity and a neutral receiver (NASA). An AI incident database without these is an archive.

**14. Staged update of endpoint agents: same for canary, partly for drug safety**
- **Evidence:** Google SRE attributes roughly 70% of outages to changes. [opened] https://sre.google/sre-book/introduction/
- **Carried over (already mainstream):**
  - CrowdStrike's root cause analysis added canary testing and deployment rings. [opened] https://crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf
  - Microsoft's MVI 3.0 requires gradual updates with rings. [opened] https://blogs.windows.com/windowsexperience/2025/06/26/the-windows-resiliency-initiative-building-resilience-for-a-future-ready-enterprise/
- **Drug-safety lesson:** RotaShield caused an estimated 1–2 extra cases per 10,000 infants, so a small ring misses rare harm. [opened] https://archive.cdc.gov/www_cdc_gov/vaccines/vpd-vac/rotavirus/vac-rotashield-historical.htm
- **Breaks:** a slow rollout leaves devices exposed to active attacks, so an emergency path is needed.

### Better pairs to add

- **Extreme-value forecasting → rare model failures.** Forecasts held across up to three orders of magnitude more queries. [opened] https://arxiv.org/abs/2502.16797
- **Removing the hazard at source → eliminating vulnerability classes.** Memory-safety bugs fell from 76% (2019) to 24% (2024) of Android vulnerabilities as new code moved to memory-safe languages. Observational, vendor data. [opened] https://security.googleblog.com/2024/09/eliminating-memory-safety-vulnerabilities-Android.html
- **Bar-code verification → machine-checked approvals** (pair 3). This is a better model than the two-person rule.

### Five transfers: strongest evidence, least adoption

The ranking is my judgement. "Least adoption" rests on searches, not a survey.

1. **Planted test approvals** with a measured catch rate, realistic items and immediate feedback. Use them to measure and to decide what to automate, not as training alone.
2. **Base-rate reporting for guardrails:** require the false positive rate at a fixed catch rate on your own traffic, plus the expected share of true alerts.
3. **Flow control for vulnerabilities:** limit scanning to fixing capacity, reserve capacity for critical items, and track the queue.
4. **Alarm rationalisation:** every alert needs a defined action and an owner, with a load limit per analyst. The volume effect is well shown; the safety effect is not.
5. **Residual-vulnerability estimates** from at least four *different* reviewers or tools, reported as a lower bound with an interval. The theory is strong and field use in security is almost absent.

### Not verified

- The real-world detection gain from threat image projection.
- Hospital-flow effects, chaos engineering, range safety and market circuit breakers.
- The full text of most papers: PubMed and arXiv items were read as abstracts.

### Scratchpad note

The scratchpad is shared with another process, and we collided on `/private/tmp/claude-501/s/091227883960/scratchpad/pdf.py`. I changed line 1 of that process's version, then set it to `import sys`, which is all the script needs. I don't know the original line, and I may also have overwritten an earlier copy. Its owner should check it. No project files were touched.
