# 检索笔记：终端、云、身份、网络、情报、响应、反欺诈、意识和供应商

> 调研快照，截至 2026-12-08，不再更新。

检索笔记原文（英文），2026 年 12 月 8 日。由检索代理读取和汇总。第 28、29 章采用的数字，作者另外在原页核对过；没有采用的没有再核对。产品页面变化很快，引用前先打开原页。

---


All pages were checked on 2026-12-08. Dates in the text are publication dates.

**Marks**
- **[opened]**: I opened the page and took the fact from it. Some pages were read as raw text, others through a reader tool that returns extracts.
- **[abstract]**: I opened only the abstract page of the paper.
- **[vendor-claimed]**: the maker, or a customer story on the maker's site, measured or stated it.
- **[secondary]**: a search index, a news article or a third party, not the original.
- **[not found]**: I searched and found nothing. This does not mean it does not exist.
- **(my reading)**: my inference, not stated by the source.

**Not repeated here** (already in the handbook notes): Project Ire recall, the Sophos agent telemetry post, ASTRA, the Microsoft phishing triage trial, arXiv 2503.23175, the CrowdStrike 2024 outage.

## Findings that cross domains

1. **Independent evidence is uneven.** It is good for deepfake detection, phishing training, encrypted traffic and LLM log investigation. It is thin or absent for the commercial agents in endpoint, cloud, identity, NDR and third-party risk.
2. **"Accuracy" often means agreement with the vendor's or customer's own analysts.** Examples: Charlotte AI (98%) and Wiz Blue Agent at ZS (95.17%). Neither source gives a sample size.
3. **Accuracy hides missed attacks when most samples are benign.** SafeLine's own table shows 99.45% accuracy next to 71.65% detection.
4. **Narrow tasks work better than open ones.** Models do well on a bounded question with prepared evidence. They do badly when told to "find the attack" in raw logs: the best model flagged 3.8% of malicious events.
5. **The stronger designs share one shape:** code or rules narrow the input, the model judges, a second step checks with more evidence, and a person approves changes with real effects.
6. **Evidence the agent reads can attack the agent.** Text injected in cloud logs made one model run the attacker's command in 86.2% of trials.

---

## 1. Endpoint security and malware analysis

### Current state and difficulty
- VirusTotal receives more than two million samples a day, so full decompilation of each file is too slow and costly. 2025-11. [opened][vendor-claimed] https://blog.virustotal.com/2025/11/reversing-at-scale-ai-powered-malware.html
- A file judged alone lacks context. The same behaviour can be a backdoor or a normal developer tool.

### How AI is used
Alert triage, code explanation for files, investigation reports, and response inside limits set by the customer.

### Product A: VirusTotal Code Insight (Google)
- **Commercial or licence:** commercial service. I did not check which tiers include it.
- **Input:** the raw Mach-O binary only. No metadata, no earlier antivirus results. [opened]
- **Pipeline:** Binary Ninja extracts entry points, imports, exports, strings and selected function summaries. This shortened form goes to Gemini in one call, which writes a summary and a verdict. [opened]
- **Checks:** the post describes no second model. Disagreements with antivirus engines were reviewed, and Microsoft confirmed its own errors. [opened]
- **Actions:** none on endpoints. It gives an opinion.
- **Result:** 9,981 first-seen Mach-O files on 2025-10-18. Code Insight called 164 malicious; antivirus engines flagged 67. It helped identify 30 false positives from Microsoft's engine, fixed on 31 October. [opened][vendor-claimed]
- **What the result does not show:** there is no labelled ground truth, so there is no recall or precision. "Nearly 100" files that engines missed include keygens, adware and grayware. [opened]
- **Admitted failure:** it described a component of the Hopper decompiler correctly but called it malicious. [opened]
- **Borrow:** shorten the input with a deterministic tool first; use the model to challenge existing detections in both directions.
- **Do not borrow:** a block decision from a single model verdict without context.

### Product B: CrowdStrike Charlotte AI Detection Triage
- **Commercial or licence:** commercial, Falcon platform.
- **Input and training:** endpoint detections; trained on "millions of real-world triage decisions" of the Falcon Complete team. 2025-02-13. [opened][vendor-claimed] https://www.crowdstrike.com/en-us/blog/agentic-ai-innovation-in-cybersecurity-charlotte-ai-detection-triage/
- **Models:** not named. [not found]
- **Output:** true or false positive, priority, recommended action.
- **Actions and approval:** follow-on steps such as containment run through Falcon Fusion workflows. The customer sets when this is automatic ("bounded autonomy"). [opened]
- **Result:** more than 98% agreement with Falcon Complete analysts. No sample size or period. [opened][vendor-claimed]
- **The "40 hours a week" figure** is average alerts triaged multiplied by an assumed five minutes each. It is an estimate, not a measurement. [opened]
- **Weak point:** training labels and test labels come from the same team (my reading).
- **Borrow:** separate the verdict from the action, and let the customer set the action limits.
- **Do not borrow:** agreement with your own analysts as the only quality measure.

### Also checked: SentinelOne Purple AI
- More than 8,500 critical autonomous investigations a day. Teams decide where it acts alone and where it waits for a person; actions are described as traceable and overrideable. 2026-08-03. [secondary][vendor-claimed] https://www.helpnetsecurity.com/2026/08/03/sentinelone-security-operations-automation/
- This is volume, not correctness. No error rate was given.

### Real-world difficulties
- Grayware has no clear right answer.
- Agreement measures copy the analysts' blind spots.
- Shortened input can drop the malicious part (my reading).

### Independent evidence
**None found for these AI features.** Classic endpoint tests exist (AV-Comparatives, already in the notes) but do not test the assistants separately.

---

## 2. Cloud security posture and investigation

### Current state and difficulty
- Most cloud questions are about a whole population: "which roles can read this data?" A partial answer is a wrong answer.
- In one test a coding agent sampled 40 of about 5,000 buckets and reported that no bucket policies exist. In fact 65 buckets had a wildcard-principal read grant. 2026-09. [opened][vendor-claimed] https://arxiv.org/abs/2609.30345

### How AI is used
Alert investigation, attack path explanation, configuration review, and suggested fixes.

### Product A: Wiz Blue Agent
- **Commercial or licence:** commercial; generally available to Wiz Defend customers since 2026-03-30. [opened] https://www.wiz.io/blog/wiz-blue-agent-generally-available
- **Input:** Security Graph, cloud events, runtime signals, forensic files from the Wiz Sensor, pull requests and code owners. [opened]
- **Agents:** a main investigator, a Forensics sub-agent and a Code Analysis sub-agent. The second separates unusual but legitimate application behaviour from an attack. [opened]
- **Checks:** shows each question, the data retrieved and how it changed the verdict, with a confidence level. How confidence is calculated is not stated. [opened]
- **Actions:** Wiz Workflows can escalate, notify or start containment based on verdict and confidence. The post mentions no mandatory approval. [opened]
- **Result:** customer ZS reports about 95.17% accuracy after three months of parallel investigation by its own analysts. Sample size not stated. Page undated. [opened][vendor-claimed] https://www.wiz.io/customers/zs-blue-agent
- **How ZS uses it:** it closes a defined set of low-severity detections; analysts review all closed items at the end of each shift. Automated remediation is only planned. [opened]
- **Borrow:** the ZS rollout. Run in parallel first, start with low severity, then review closures every shift.
- **Do not borrow:** model-stated confidence as a containment trigger before you calibrate it on your own cases.

### Product B: 阿里云云安全中心 AI 告警分析与降噪
- **Commercial or licence:** commercial; needs a paid edition or pay-as-you-go host and container security. Page date not captured. [opened] https://help.aliyun.com/zh/security-center/user-guide/ai-alert-analysis-and-processing
- **Input:** alert details, process and network data, and 60 days of suspicious behaviour on the host. [opened]
- **Output:** three classes: 真实攻击, 疑似误报, 信息不足. [opened]
- **Actions and approval:** the AI proposes a plan for files, processes or IPs. A person checks it and clicks 确认执行. [opened]
- **Limits in code:** [opened]
  - at most 20 alerts per host per day are judged;
  - only new alerts after activation;
  - only some alert types;
  - automatic handling needs both a "real attack" verdict and a concrete entity.
- **Result:** no accuracy figure on the page. [not found]
- **Borrow:** the third class "not enough information", and the rule that an action needs a concrete object.
- **Watch:** the daily cap means alerts above 20 on a noisy host are not judged. An attacker could create noise first (my reading).

### Also checked
- **AWS Security Incident Response investigative agent:** see domain 7.
- **Sweet Security:** claims noise reduced to 0.04% and a false positive rate under 1%. The post does not say how either was measured. 2025-01-15. [opened][vendor-claimed] https://www.sweet.security/blog/hit-1-false-positive-rate-with-sweets-patent-pending-llm-cloud-detection-engine

### Evidence from outside the product vendors
- **UK AI Security Institute, own AWS staging platform, two weeks:** [opened] 2026-07-07. https://www.aisi.gov.uk/blog/finding-cloud-misconfigurations-with-frontier-ai-a-case-study
  - Models found real unknown flaws, including a five-step chain to other users' data.
  - One model found that chain for under £150 in tokens; the whole project used under £1,000.
  - Source code review gave the most "critical" reports but was the noisiest, and it took the most human time in the end.
  - One basic commercial alerting system flagged none of the agent's activity.
- **LogJack:** 42 payloads, 8 models. Verbatim execution of commands injected through cloud logs ranged from 0% to 86.2%. Azure Prompt Shield detected 1 of 32 payloads and GCP Model Armor none. 2026-04. [opened] https://arxiv.org/abs/2604.15368
- **Context layer against coding agents:** on 28 AWS questions, coverage was 0.549 for Sola's product, 0.340 for Claude Code and 0.281 for Codex. Sola wrote the paper about its own product. 2026-09. [opened][vendor-claimed] https://arxiv.org/abs/2609.30345

### Real-world difficulties
- Incomplete listing presented as a complete answer.
- Severity inflated by the model.
- Log content controlled by the attacker.

### Independent evidence
**Partial.** AISI is a credible user report, not a product comparison. I found no independent test of Wiz, 阿里云 or 腾讯云 investigation agents.

---

## 3. Identity and access

### Current state and difficulty
- Reviewers get more items than they can judge, so reviews become automatic approval.
- A wrong policy can lock out the company. A missing one leaves accounts exposed.

### How AI is used
Finding policy gaps, merging policies, planning rollout, sorting access reviews by risk, and drafting least-privilege policies.

### Product A: Microsoft Entra Conditional Access Optimization Agent
- **Commercial or licence:** commercial; needs Entra ID P1 and Security Compute Units. Page updated 2026-12-07. [opened] https://learn.microsoft.com/en-us/entra/security-copilot/conditional-access-agent-optimization
- **Input:** all Conditional Access policies; users, applications and agent identities from the last 24 hours; optional Intune, Global Secure Access and Defender signals. [opened]
- **Rules around the model:** [opened]
  - a scan finds policy gaps and removes suggestions already made;
  - two policies can be merged only if they differ by no more than two conditions or controls.
- **Actions and approval:** new policies are created in report-only mode. Existing policies change only after an administrator approves. [opened]
- **Rollout control:** five phases, from small low-risk groups to large ones. If more than 10% of sign-ins are blocked in a phase, the rollout pauses at once. [opened] https://learn.microsoft.com/en-us/entra/security-copilot/conditional-access-agent-optimization-phased-rollout
- **Admitted limits:** 300 users and 150 applications per run; 40 policy pairs per run; a run cannot be stopped; suggestions cannot be customised. [opened]
- **Result:** randomised trial, 162 freelancers with identity experience, simulated small organisation. Accuracy rose 48% and time fell 43% across four tasks. 2025-11. [opened][vendor-claimed] https://arxiv.org/abs/2511.13865

| Task | Score without agent | Score with agent | Time saved |
|---|---|---|---|
| Merge policies | 0.44 | 0.60 | 60% |
| Find missing baselines | 0.15 | 0.46 | 31% |
| Plan phased rollout | 0.72 | 0.85 | 37% |
| Add users | 0.49 | 0.76 | 45% |

- **Read the table with care:** with the agent, people still scored only 0.46 on missing baselines. The authors work for Microsoft, and they did not measure over-reliance.
- **Borrow:** report-only first, phased groups, and an automatic stop at a fixed threshold. This is the best action design in this document.
- **Do not borrow:** a 24-hour window or a 300-user cap as your only coverage check.

### Product B: Opal Paladin, AI-guided access reviews
- **Commercial or licence:** commercial. Launch date 2026-06-15. [secondary for the date] https://www.opal.dev/blog/ai-guided-access-reviews
- **Input:** resource sensitivity, requester risk, time context, and the customer's own written policy. [opened][vendor-claimed]
- **Output:** risk groups with the signals used for each recommendation. [opened]
- **Actions and approval:** the customer sets the autonomy level and the confidence needed. Critical and elevated items always go to a person. Self-review is blocked. Recommendations and approvals are logged. [opened][vendor-claimed]
- **Models and accuracy:** [not found]
- **Borrow:** use AI to move attention to risky grants, not to finish the review faster.
- **Risk:** one-click approval of everything "low risk" is still automatic approval (my reading). Sample it.

### A useful negative case
- Microsoft's **Access Review Agent** did not reach general availability. Its page said the preview was being reassessed after customer feedback and would be removed on 2026-03-27. [secondary: quoted from a search index] The old address now opens the general access review page. [opened] https://learn.microsoft.com/en-us/entra/security-copilot/access-review-agent

### Real-world difficulties
- "Used in the last 90 days" does not mean "needed", and "unused" does not mean "safe to remove" (my reading).
- Yearly or emergency access looks unused.
- Business reasons are often not recorded anywhere the model can read.

### Independent evidence
**None found for commercial products.** The best number is Microsoft's trial of its own agent.

---

## 4. Network security

### Current state and difficulty
- Most traffic is encrypted, so detection relies on metadata.
- WAF rules trade missed attacks against blocked customers.

### How AI is used
Machine learning scores for requests, LLM judgement after a detection engine, automated investigation in NDR, and LLMs as attackers to test a WAF.

### Product A: Cloudflare WAF (attack score and adaptive AI tester)
- **Commercial or licence:** commercial. Full score for Enterprise; Business plans see only the class. [opened] https://developers.cloudflare.com/waf/detections/attack-score
- **In the traffic path:** a machine learning model gives each request a score from 1 to 99. No LLM is described there. 1–20 is "attack" and 21–50 is "likely attack". [opened]
- **Admitted limit:** Cloudflare does not recommend blocking on every score below 50, because that range can include legitimate requests. It suggests starting at 20 or lower, together with Managed Rules. [opened]
- **Outside the traffic path, the AI tester:** [opened][vendor-claimed] 2026-09-29. https://blog.cloudflare.com/adaptive-ai-waf-testing/
  - One model call proposes a variation of a blocked attack; a second reviews the response.
  - Code sends the requests, checks the host allowlist, disables redirects and enforces the attempt limit.
  - The models cannot see rules or deploy them. Response text is treated as untrusted.
  - A request that passes is a lead. People replay and confirm it.
- **Result:** 45 scenarios and 1,107 attempts. After human review: 558 blocked requests and 49 findings, 48 of them in command injection and SSRF. One customer staging environment.
- **What the result shows:** 607 of 1,107 attempts were usable (55%, my calculation). The rest were malformed, benign, duplicate or out of scope.
- **Borrow:** keep LLMs out of the request path, use them to attack your own rules, and turn confirmed findings into regression tests.
- **Do not borrow:** counting unblocked requests as bypasses without replay.

### Product B: 长亭雷池 SafeLine
- **Commercial or licence:** commercial product and a community edition whose repository carries GPL-3.0. I did not check whether the detection engine source is included. [opened] https://github.com/chaitin/SafeLine
- **Architecture, official:** semantic analysis combined with machine learning. [opened][vendor-claimed] https://www.chaitin.cn/zh/safeline
- **Architecture, partner community article:** decode nested encodings, split into tokens, build a syntax tree, then a light AI model judges intent. Not a white paper. [opened][secondary] https://bbs.chaitin.cn/topic/9384
- **Actions:** blocks requests in line, in balanced or strict mode.
- **Result in the project README** (33,669 samples, undated, method not shown): [opened][vendor-claimed]

| | ModSecurity level 1 | Cloudflare | SafeLine balanced | SafeLine strict |
|---|---|---|---|---|
| Detection | 69.74% | 10.70% | 71.65% | 76.17% |
| False positive | 17.58% | 0.07% | 0.07% | 0.22% |
| Accuracy | 82.20% | 98.40% | 99.45% | 99.38% |

- **Conflict:** the community article claims 99.99% accuracy. The README shows 99.45% accuracy and misses about 28% of attacks in balanced mode. Use the README table and quote detection, not accuracy.
- **Borrow:** parse the payload as code before judging it; offer two modes with a published trade-off.
- **Do not borrow:** accuracy as the headline number.

### Also checked
- **Darktrace Cyber AI Analyst:** an alert starts several hypotheses; the system collects data to confirm or reject each one, then raises an incident for people. Darktrace says it is "not a generative AI system". [opened][vendor-claimed] https://www.darktrace.com/blog/reimagining-your-soc-overcoming-alert-fatigue-with-ai-led-investigations
  - It claims fewer than 4% of investigations need human review, with no source. [opened][vendor-claimed] https://darktrace.com/cyber-ai-analyst
- **阿里云 Agentic NDR:** five agents: detect, confirm whether the attack succeeded, group events, analyse, respond. The response agent can block through the cloud firewall "无需人工介入". No accuracy figure. 2026-04-27. [opened][vendor-claimed] https://developer.aliyun.com/article/1731291
  - The "attack confirmation" step, which compares payload with server response, is worth borrowing. Blocking with no person is not, until false blocks are measured.

### Evidence on encrypted traffic
- **SIGCOMM 2025, Politecnico di Torino and others:** published models looked strong because packets of one flow were in both training and test data. ET-BERT on TLS-120 fell from 97.4% to 28.0% when whole flows were kept apart. [opened] https://arxiv.org/abs/2507.16438
- Simple models with hand-made features (macro F1 82.4 on TLS-120) beat the best pre-trained model (63.7). [opened]
- **Buying question:** "Was your test split by flow, by time and by site?"

### WAF comparison, not independent
- Check Point tested 14 vendors with over 1 million legitimate requests and 74,000 payloads, and ranked itself first (99.5% detection, 0.56% false positives). It reports 54.4% false positives for Azure WAF and 63.46% detection for Cloudflare. 2026-02-11. [opened][vendor-claimed] https://blog.checkpoint.com/securing-the-cloud/waf-security-test-results-2026-why-prevention-first-matters-more-than-ever/
- Cloudflare's detection is 63.46% here and 10.70% in SafeLine's table. Vendor comparisons depend on configuration and samples.

### Independent evidence
**Good for encrypted traffic research. None found for NDR products or LLM-assisted WAFs.**

---

## 5. Fraud, deepfake and business risk control

### Current state and difficulty
- Arup lost HK$200 million: a video call with a fake CFO and fake colleagues led to 15 transfers. 2024-05. [opened][secondary] https://www.dezeen.com/2024/05/17/arup-victim-deepfake-video-scam/
- Detectors learn old generators and fail on new ones.
- A 2026 position paper argues that research still targets public-figure face swaps, while observed harm is mostly intimate imagery, voice-clone scams and emotional fraud. 2026-05. [abstract] https://arxiv.org/abs/2605.12075

### How AI is used
Media detectors, liveness and device checks, transaction models, and voice risk scores in call centres.

### Product A: Reality Defender
- **Commercial or licence:** commercial API and platform.
- **Architecture:** several models run at the same time for each media type. 2024-05-14. [opened][vendor-claimed] https://realitydefender.com/insights/multiple-detection-models
- **Output:** authentic, suspicious or fake, plus a score per model. [secondary]
- **Actions:** gives a score; the customer decides.
- **Two outside tests, opposite pictures:**
  - **Images:** best of nine tools: 93.51% accuracy, 5.53% FAR (the paper uses it for real images called fake), on political images from social media. Tested 2025-09. [opened] https://arxiv.org/abs/2510.16556
  - **Audio:** 71.3% accuracy; 53.7% of real clips called fake; 17.2% of clips rejected (under 1.5 seconds). 4,524 English clips. 2026. [opened] https://www.podonos.com/blog/deepfake-audio-benchmark
- **Caution on the audio test:** Podonos sells voice evaluation and has published work with Resemble AI, the top scorer in this edition.
- **Borrow:** several detectors, and a "suspicious" class between real and fake.
- **Do not borrow:** one vendor's result on one media type as proof for another.

### Product B: 蚂蚁数科 ZOLOZ
- **Commercial or licence:** commercial identity verification.
- **Architecture, three layers:** device environment checks; liveness models in the application; risk rules in the business layer. It separates presentation attacks (a fake shown to the camera) from injection attacks (the camera feed is replaced). 2025-07-14. [opened][secondary][vendor-claimed] https://www.qbitai.com/2025/07/308856.html
- **Result:** at banks in Southeast Asia the deepfake attack rate peaked at 10% of face checks in 2024 and fell to 4% after deployment. Recognition accuracy is stated as 99.9%. No test set or false rejection rate. [same source]
- **Borrow:** check the device and the camera path before judging the face. This does not depend on the newest generator.
- **Do not borrow:** the 99.9% figure.

### Also checked
- **Stripe card testing:** three model levels: how common attacks are, where they are, and each transaction. Together they move the block threshold, so controls relax after an attack. Labels partly come from expert review. Successful attacks fell 80% in two years. 2024-12-12. [opened][vendor-claimed] https://stripe.com/blog/the-ml-flywheel-how-we-continually-improve-our-models-to-reduce-card-testing
  - Its payments foundation model raised detection on large businesses "by 64%". 2025-05. [secondary][vendor-claimed] https://techcrunch.com/2025/05/07/stripe-unveils-ai-foundation-model-for-payments-reveals-deeper-partnership-with-nvidia
  - The often quoted "59% to 97%" comes from an employee's LinkedIn post that I did not open. [secondary]
- **Pindrop:** all but 3 of 84 clips correct in a 2024 NPR experiment. NPR says it "is not a formal test". English only, clips of 5 to 8 seconds, one voice generator. 2024-04. [opened] https://text.npr.org/1241446778

### Independent evidence
**Yes, and it is sobering.**
- **Deepfake-Eval-2024** (TrueMedia.org and universities; vendors did not see the data): the AUC of open models fell by 50% for video, 48% for audio and 45% for images. Best commercial accuracy: video 0.78, audio 0.89, image 0.82. No commercial model reached 90%. Vendor names are hidden by contract. [opened] https://arxiv.org/abs/2503.02857
- **Political deepfakes:** all three commercial video tools scored below a dummy that calls everything fake. [opened] https://arxiv.org/abs/2510.16556

### Real-world difficulties
- Real customers rejected as fake.
- Compression, short clips and languages other than English.
- **Practical conclusion (my reading):** use detectors as one signal. For payments, rely on call-back through a known number, two approvers and transfer limits. These would apply even when the fake is perfect.

---

## 6. Threat intelligence and attack surface management

### Current state and difficulty
- Reports are long, sources repeat each other, and few items matter to one company.
- Attack surface tools list many assets, but ownership and real reachability are uncertain.

### How AI is used
Question answering over intelligence, matching dark web posts to a company profile, malware explanation, and reconnaissance with human validation.

### Product A: Google Threat Intelligence, agentic platform and dark web intelligence
- **Commercial or licence:** commercial; the agentic platform needs Enterprise or Enterprise Plus. [opened] https://gtidocs.virustotal.com/docs/agentic-platform
- **Architecture:** Gemini 3 with retrieval over Google's own intelligence; separate agents for intelligence questions and for malware analysis. It shows the plan, each tool call and the raw data returned. [opened]
- **Dark web module (public preview, 2026-03):** Gemini builds a company profile from public sources with citations, tags posts, compares vectors, and separates "specifically about us" from "could be about us". [secondary] https://www.theregister.com/2026/03/23/google_dark_web_ai
- **Actions:** reports and alerts. I saw no containment action in these pages.
- **Result:** 8 to 10 million events a day and 98% accuracy in **internal** tests. No test set, and no precision or recall. [secondary][vendor-claimed]
- **Why 98% is not enough (my calculation):** 2% errors on 8 million events would be 160,000 a day. The figure cannot be used without precision and recall.
- **Admitted limit:** it "may sometimes produce inaccurate information"; users should double-check critical facts. [opened]
- **Borrow:** a company profile the customer can correct, and the split between certain and possible matches.
- **Do not borrow:** a headline accuracy without the base rate.

### Product B: Precisely's in-house attack surface skill
- **Commercial or licence:** internal system, not sold. 2026-11-05. [opened] https://www.precisely.com/blog/engineering/how-we-built-ai-powered-attack-surface-management-in-house/
- **Architecture, three layers:** [opened]
  - outside-in: a model follows a written assessment method, stored as a skill file;
  - inside-out: cloud posture findings pass a filter that checks public IP, bucket policy, endpoint access and routing;
  - threat intelligence: leaked credentials are sorted by source.
- **Checks:** a finding enters the report only with a working reproduction, and after the question "does it feed a larger attack chain?".
- **Approval:** people decide exploitability and severity. Credentials stolen from a device trigger password reset and session invalidation.
- **Result:** "multi-week manual effort compressed into days". No counts and no error rate. [vendor-claimed]
- **Borrow:** the reachability filter. The team calls it the most important design decision in the pipeline.
- **Limit:** it works on an approved scope. It does not solve unknown ownership.

### Independent evidence
**Some for models, none found for products.**
- **AthenaBench:** GPT-5 was best overall at 66.1%. Knowledge questions 92.0%; threat actor attribution only 39%; mitigation advice F1 32.6%. Revised 2026-02. [opened] https://arxiv.org/abs/2511.01144
- **Use:** let AI summarise and map. Do not let it attribute an attack to a group.

### Real-world difficulties
- Criminals lie about what they sell.
- Wrong asset ownership leads to scanning somebody else's system. Keep an approved scope list (my reading).

---

## 7. Incident response and forensics

### Current state and difficulty
- Investigators read hundreds of millions of records from hundreds of log types, sometimes for weeks. 2025-08. [opened][vendor-claimed] https://elie.net/talk/autonomous-timeline-analysis-and-threat-hunting-an-ai-agent-for-timesketch
- Evidence must be complete and repeatable. Model output is neither by default.

### How AI is used
Evidence collection, timeline building, first-pass log review, and report drafts.

### Product A: AWS Security Incident Response, AI investigative agent
- **Commercial or licence:** part of a commercial AWS service; launched 2025-11. Only for AWS-supported cases. [opened] https://docs.aws.amazon.com/security-ir/latest/userguide/ai-investigative-agent.md
- **Input:** the case text, optional answers to clarifying questions, CloudTrail, IAM, EC2 and Cost Explorer. If nobody answers in 10 minutes, it starts anyway. [opened]
- **Process:** collects evidence, correlates it, builds a timeline and posts a summary to the case. AWS engineers work on the same case in parallel. [opened]
- **Permissions:** read-only service role. Every query is logged in CloudTrail. [opened]
- **Actions:** none on resources. The customer must verify findings and keep human oversight. [opened]
- **Result:** "from days to hours". No measurement shown. [vendor-claimed]
- **Limits:** four named data sources, so application logs and memory are outside its listed view (my reading).
- **Borrow:** read-only role, full audit of the agent's own queries, and a human investigator in parallel.
- **Do not borrow:** a shared support role as the only identity. A separate identity makes the agent's queries easier to tell apart (my reading).

### Product B: Google Sec-Gemini agent in Timesketch
- **Commercial or licence:** Timesketch is open source, Apache-2.0. [opened] https://github.com/google/timesketch The licence and availability of the Sec-Gemini agent: [not found]
- **Input:** log timelines already normalised by tools such as Plaso.
- **Process:** the agent searches for signs of compromise without fixed signatures, then links and explains individual log records. [opened][vendor-claimed]
- **Checks:** an AI panel lets investigators inspect findings against the records.
- **Actions:** analysis only, as described.
- **Result:** 100 real compromised systems, "high recall and precision". The page gives no numbers. Black Hat 2025. [opened][vendor-claimed]
- **Borrow:** each finding points to a log record, inside the tool investigators already use.
- **Do not borrow:** the claim, until numbers are published.

### Independent evidence
**Yes for models. None found for commercial agents.**
- **SIABench** (Concordia University and others): 25 full investigations, 11 models. The best model answered 81.7% of questions on average but fully solved only 8 of 25. On the hard memory forensics case it scored 33.33%. 2026-03. [opened] https://arxiv.org/abs/2603.06422
- **AuditBench** (University of Chicago, Berkeley, Google): 51 scenarios, five models. Models are too suspicious. In the lab classification task two of five models flagged 18 of 21 benign log chunks. Larger models were not always better. Revised 2026-09. [opened] https://arxiv.org/abs/2606.10281
- **Cyber Defense Benchmark:** raw Windows logs with no hints. The best of five models flagged 3.8% of malicious events. Author affiliations not checked. 2026-04. [abstract] https://arxiv.org/abs/2604.19533
- **DFIR-Metric:** top models exceed 90% on knowledge questions. In 500 disk string-search cases the best got 38.5% partial credit, and models invented files, commands and paths. 2025-05. [opened] https://arxiv.org/abs/2505.19973

### Real-world difficulties
- A partly right timeline looks complete.
- Invented paths in a forensic report damage its value as evidence.
- Injected log text can steer the agent (see LogJack, domain 2).
- **Practical conclusion (my reading):** every sentence in an AI timeline needs a record ID that code can look up. Reject sentences without one.

---

## 8. Security awareness and phishing simulation

### Current state and difficulty
The basic question is whether training works at all.
- **UC San Diego Health:** randomised, 8 months, more than 19,500 employees, 10 campaigns. Training after a click reduced failures by only 2%. Recent annual training had no significant relationship with failure. [opened] https://today.ucsd.edu/story/cybersecurity-training-programs-dont-prevent-employees-from-falling-for-phishing-scams
  - 75% of users spent a minute or less on the training page.
  - The lure decides the result: 1.82% clicked an Outlook password message, 30.8% a holiday policy message.
  - The authors recommend technical measures: two-factor authentication, and password managers that work only on the correct domain.

### How AI is used
Writing lures, choosing difficulty per person, assigning training, and scoring risk.

### AI makes the attack better
- **USENIX Security 2026:** 7,700 participants. LLM spear phishing based on web searches almost tripled the click rate of generic phishing. [abstract] https://www.usenix.org/conference/usenixsecurity26/presentation/czybik
- **Heiding and others:** 101 participants. Click rate 54% for fully automated AI, 54% for human experts, 12% for control. 2024-11. [abstract] https://arxiv.org/abs/2412.00586

### Product A: KnowBe4 AIDA Orchestration
- **Commercial or licence:** commercial; launched 2026-02-24. [opened][vendor-claimed] https://www.knowbe4.com/press/knowbe4-launches-aida-orchestration-as-the-first-fully-autonomous-agent-for-human-risk-management
- **Architecture:** a coordinating agent uses other agents, such as template generation and remedial training. It picks test, difficulty, time and training for each user. [opened]
- **Rules and approval:** administrators write "Plans" with limits on frequency, training amount and user groups. Inside a plan it acts without approval. [opened] https://www.knowbe4.com/products/aida/agents/orchestration
- **Result:** "significant reduction" in risk score, with no number. The risk score is KnowBe4's own measure. [vendor-claimed]
- **Borrow:** limits on how often a person is tested.
- **Do not borrow:** a vendor risk score as the outcome. Measure reports of real phishing and time to first report.

### Product B: Hoxhunt AI spear phishing agent (JKR)
- **Commercial or licence:** commercial training platform; the agent was used in an internal experiment.
- **Architecture:** gets role, country and similar context. It either writes a new lure or improves a human one. Prompts and models are refined over time. [opened][vendor-claimed] https://hoxhunt.com/blog/ai-powered-phishing-vs-humans
- **Result:** 2025-03: 2.78% of users clicked AI lures and 2.25% human ones; 70,000 AI simulations. In 2024-11 humans were ahead, 2.3% to 2.1%. [opened][vendor-claimed]
- **Read with care:** the headline "24% more effective" is a difference of 0.53 percentage points. The page also prints 23.8% and 23.3% for the same comparison. Hoxhunt says the 2023 method differs and is not comparable.
- **Borrow:** compare AI lures with human lures on the same population.
- **Do not borrow:** relative percentages without absolute rates.

### Does AI-written training help?
- Two controlled studies (480 people): AI-written training improved scores. Complex psychological personalisation gave no measurable advantage over good generic content. 2025-12. [abstract] https://arxiv.org/abs/2512.01893
- This measured learning in a study, not clicks at work.

### Real-world difficulties
- Personal profiles for lures are personal data. Check the legal basis first (my reading).
- Lures about pay or holidays get clicks and damage trust (my reading).
- Harder lures raise the click rate, so rates from different campaigns cannot be compared.

### Independent evidence
**Strong, and mostly against the category.** No independent field trial of an AI training agent was found.

---

## 9. Supply chain and third-party risk

### Current state and difficulty
- Questionnaires take weeks, and answers are the supplier's own claims.
- A SOC 2 report covers only its scope and a past period, and often excludes the supplier's own suppliers. UpGuard says one report supports on average 61% of the checks in its assessment. [opened][vendor-claimed] https://www.upguard.com/blog/chatgpt-or-claude-for-vendor-risk-assessments
- Malicious packages and commits move faster than any yearly review.

### How AI is used
Reading supplier documents, finding gaps and contradictions, and judging code changes and packages.

### Product A: Datadog BewAIre
- **Commercial or licence:** internal system. Pull request detection was in preview for Datadog SAST customers in 2025-10. [opened][vendor-claimed] https://www.datadoghq.com/blog/engineering/malicious-pull-requests.md
- **Architecture, 2026-06:** [opened] https://www.datadoghq.com/blog/engineering/scaling-malicious-code-detection.md
  - **Rules first:** code extracts domains and checks them against a list of lookalike Datadog domains.
  - **Filter:** a cheap model asks "is anything suspicious?". Benign changes exit here.
  - **Review:** a stronger model investigates with tools: commits, file content, contributor history, dependency data.
  - **Large packages:** the reviewer gets a map of files and reads only what it needs.
- **Actions and approval:** it raises a signal. Security engineers investigate; researchers check flagged packages by hand.
- **Results, all measured by Datadog:**
  - 690 test diffs: accuracy rose from 97.4% to 99.86% with the second stage; false positives fell from 17 to 0.
  - Confirmed malicious packages: 95.5% detected.
  - node-ipc: detected within 5 minutes, published to customers in under 50 minutes. 2026-05.
  - Estimated cost per package: $0.025 at the median size, $0.072 at the 90th percentile.
- **Numbers that do not fit together:** the 2025 post claims a 0.03% false positive rate. The 2026 post reports 17 false positives in 690 diffs before the second stage (about 2.5%, my calculation). The data sets probably differ. Do not quote 0.03% alone.
- **Admitted failures:** early versions had over 10% false positives; the filter accepted lookalike domains until rules were added; large inputs reduced quality.
- **Borrow:** the whole shape: rules, cheap filter, investigator with tools, human. Also months of shadow mode and red-team prompt injection tests.
- **Limit:** whatever the cheap filter passes is never investigated.

### Product B: Mercari's supplier review assistant
- **Commercial or licence:** internal, with sample code in the post. 2024-12-15. [opened] https://engineering.mercari.com/en/blog/entry/20241215-llms-at-work
- **Architecture:** code generates questions from a supplier profile; search finds public pages; GPT-4o answers only from retrieved documents; each answer has a confidence score.
- **Rules:** a low score means the information was probably not published. A few low scores lead to a few direct questions; many lead to the old questionnaire.
- **Scope:** only suppliers whose inherent risk allows a lighter review.
- **Approval:** people in all involved teams approve.
- **Result:** about 50% fewer people-hours per review, **together with other process changes**. About $10 in tokens for a normal assessment of up to 100 questions. [self-reported]
- **No accuracy measurement.** The saving is not proof that the answers are right.
- **Borrow:** use AI to find what is missing, then ask the supplier only that.
- **Do not borrow:** model confidence as proof, or public claims as evidence for high-risk suppliers.

### Also checked
- **Vanta TPRM Agent:** collects evidence, summarises strengths and gaps, answers questions from collected documents. No accuracy figure or approval rule on the page. [opened][vendor-claimed] https://www.vanta.com/resources/vanta-delivers-tprm-agent

### Independent evidence
**Weak.**
- **Packages:** an academic test of 13 models on PyPI found F1 near 0.99 for "malicious or not", but about 41% worse results for naming the specific indicators. 2026-02. [secondary: search extract, paper not opened] https://arxiv.org/abs/2602.16304
- **Supplier document review:** no independent accuracy study found.

### Real-world difficulties
- Supplier documents can contain text aimed at the model (my reading).
- A good summary of a weak report is still weak evidence.
- Nobody owns follow-up after approval.

---

## Summary table

| Domain | Products taken apart | Best number | Who measured | Independent evidence | Highest action seen | Main idea to borrow |
|---|---|---|---|---|---|---|
| 1 Endpoint, malware | VirusTotal Code Insight; Charlotte AI | 164 flagged of 9,981 files; >98% agreement | Vendors | None found for the AI features | Containment inside customer limits | Deterministic shortening before the model |
| 2 Cloud | Wiz Blue Agent; 阿里云 AI 告警分析 | 95.17% agreement | Customer, on vendor site | Partial (AISI, LogJack) | Closes low-severity alerts | Parallel run, then review every closure |
| 3 Identity | Entra CA agent; Opal Paladin | +48% accuracy, −43% time (162 people) | Microsoft | None found | Creates report-only policies | Phased rollout, stops above 10% blocked |
| 4 Network | Cloudflare; 雷池 | 49 findings from 1,107 attempts; 71.65% detection at 0.07% false positives | Vendors | Encrypted traffic only | In-line blocking by engine or ML | LLM attacks the WAF, outside the traffic path |
| 5 Fraud, deepfake | Reality Defender; ZOLOZ | Best commercial: video 0.78, audio 0.89, image 0.82 | TrueMedia.org and universities | Good | Score; business rules decide | Check device and camera path first |
| 6 Intelligence, ASM | Google TI; Precisely skill | 98%, no test set | Google | Models only | Password reset for stolen credentials | Reachability filter and reproduction |
| 7 IR, forensics | AWS investigative agent; Sec-Gemini | Best model: 8 of 25 cases fully solved | Universities | Good for models, none for products | Read-only | Read-only role, every query logged |
| 8 Awareness | KnowBe4 AIDA; Hoxhunt JKR | Training effect 2% (19,500 people) | UC San Diego | Strong, mostly negative | Sends tests inside a plan | Frequency limits; measure reporting |
| 9 Supply chain, TPRM | BewAIre; Mercari assistant | 95.5% of malicious packages | Datadog | Weak | Alert to engineers | Rules, cheap filter, investigator, human |

## Not found

- Independent accuracy tests of Charlotte AI, Purple AI, Code Insight, Wiz Blue Agent, Opal Paladin, Darktrace Cyber AI Analyst, Vanta TPRM Agent or 阿里云 AI 告警分析.
- Any 2026 independent NDR product test that covers Darktrace, Vectra or ExtraHop.
- Numeric precision and recall for Sec-Gemini in Timesketch.
- Sample sizes behind the 98% (CrowdStrike), 95.17% (ZS) and 98% (Google dark web) figures.
- Published accuracy or noise-reduction figures for 腾讯云 investigation features.
- Primary material on 微步 or 奇安信 LLM threat intelligence with a test method.
- An official 长亭 white paper on how the large model works inside 雷池.
- How ConductorOne's agent decides to pass a request to a person. SailPoint: nothing usable in one search.
- Upwind: nothing in one combined search.
- A public report of an LLM agent whose wrong containment stopped a business. The SentinelOne false quarantine already in the notes came from a reputation feed.
- A field trial of an AI-run awareness programme with real phishing as the outcome.
- An independent study of LLM accuracy on SOC 2 reports or supplier questionnaires.

## Not checked

- AWS Security Agent: only search results seen (on-demand penetration testing generally available 2026-03-31). It is a testing product, so it was left out of domain 2.
- Whistic: the page refused access, so its accuracy claim is not used.
- 安全内参 article on 雷池 语义分析 3.0: the page refused the reader tool. Its content is not used.
- The full UC San Diego paper, the USENIX 2026 paper and the Sec-Gemini slides were not read, only their official web pages.
