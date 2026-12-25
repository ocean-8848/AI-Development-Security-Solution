# 检索笔记：代码安全产品

> 调研快照，截至 2026-12-08，不再更新。

检索笔记原文（英文），2026 年 12 月 8 日。由检索代理读取和汇总。第 25 章采用的数字，作者另外在原页核对过；没有采用的没有再核对。产品页面变化很快，引用前先打开原页。

---


Research date: 2026-12-08. Nothing was installed or run. Page text was treated as data.

**Labels**
- **[opened]**: I opened the source and took the fact from it.
- **[vendor-claimed]**: opened, but the number comes from the maker of the product, or from the maker of a competing product. No outside party confirmed it.
- **[secondary]**: from a search summary or a page that retells another source. Do not print the number without opening the original.
- **[not found]**: I searched and found no public source. It does not mean that it does not exist.

P = precision, R = recall, TP = true positive, FP = false positive, PoV/PoC = an input or program that triggers the vulnerability.

---

## 0. What the evidence says as a whole

1. **The program around the model matters more than the model.** In the Semgrep and Fluid Attacks tests, frontier agents and model-led products have high precision and find about 8-14% of the known vulnerabilities. Products that let a program choose the places and ask the model about each one find about 3.5-9 times more (sections 4 and 13). Both testers sell that design, so read the size of the gap with care. On small, intentionally vulnerable applications the same kind of agent finds much more, about 47-50% (sections 1 and 13). The academic study arXiv 2601.19239 also finds low recall for LLM-based detectors.
2. **A clean AI report is not evidence of safety.** In Semgrep's audit of its hardest repository, 19 of 27 real authorisation bugs were missed by all five models. In Endor's benchmark 43% of the known vulnerabilities were missed by every tool.
3. **A patch that passes automatic checks is often still wrong.** AIxCC is the best public evidence: Team Atlanta's patches passed its automatic checks for 42 vulnerabilities, and 31 scored after manual inspection.
4. **Results change between runs.** OpenAI, Anthropic, Tencent, Snyk and Harness all say so. One run is not a measurement.
5. **Independent evidence is thin.** I found no independent head-to-head of the commercial products. What is independent: AIxCC (scored by the organiser), some academic papers, and Block's test harness (a user of scanners, not a seller).

---

## 1. OpenAI Codex Security (first called Aardvark)

| Item | Content |
|---|---|
| Maker, type | OpenAI, commercial. Aardvark 2025-10; Codex Security research preview 2026-03 [opened] |
| Checked | 2026-12 |
| Input | Git repository and commits; also findings from Wiz, Snyk Open Source, Endor Labs or an uploaded report [opened] |
| Output | Finding with evidence, severity, validation result, proposed patch, draft PR [opened] |
| Price | Token use at plan rates, outside the plan allowance. The CLI `--max-cost` is an estimate, not a hard cap [opened] |

**Architecture** [opened]
1. Reads the repository and writes a **project threat model that people can edit**.
2. Scans the history once, then each commit against the whole repository and the threat model.
3. Tries to trigger each candidate in an isolated sandbox. The model cuts out small code slices, writes micro-fuzzers, can use a constraint solver (z3) from Python, and prefers an end-to-end PoC on a debug build.
4. Writes a patch, scans it again, and opens a draft PR. A person reviews it.
5. Deep scan: several workers each do a complete scan and the results are merged. It stops when new runs stop adding findings. Documented defaults: 4 workers, 3 sub-agents, stop after 4 runs without new findings, at most 40 runs, at most 96 hours.

It deliberately does not start from a SAST report. OpenAI's reason: the hard part is whether a check really works, not whether data reaches a sink, and a SAST report narrows the search too early. The later scanner import is a separate triage function.

**State handling worth copying** [opened]
- When a person marks a false positive, the reason becomes context for later scans. It does not suppress the rule, path or vulnerability class.
- Comparing two scans gives: new, persisting, reopened, not observed, resolved, unknown. "Not observed" is not "resolved".

**Results**

| Number | Test set, who measured, date | Label |
|---|---|---|
| 92% of known and synthetic vulnerabilities found | "Golden" repositories, not public; OpenAI; 2025-10 | [vendor-claimed] |
| 1.2M+ commits in 30 days, 792 critical and 10,561 high findings | Beta users; OpenAI; 2026-03 | [vendor-claimed] |
| FP down by more than 50%, over-reported severity down by more than 90% | Relative change, no starting rate given; OpenAI; 2026-03 | [vendor-claimed] |
| R 11.3%, F1 17.7% | 275 IDOR labels in 4 repositories; Semgrep (competitor); 2026-08 | [vendor-claimed] |
| R 47.30%, P 66.04% | 74 vulnerabilities in 3 Python teaching apps; 长亭 (competitor); 2026-08 | [vendor-claimed] |

92% and 11.3% are both "recall". They differ in test set, vulnerability class and tester, so neither number can be used alone.

**Admitted limits** [opened]
- Repeat scans give different results. No findings does not rule out vulnerabilities.
- Exit code 0 can occur although not every file was reviewed; the scope limitations field must be read.
- A failed validation may be an environment problem.
- Cloud scanning needs GitHub. Raw scan logs are not redacted and can contain code or credentials.
- The documentation advises starting in CI with advisory results, not blocking.

**Borrow:** editable threat model; validation in a sandbox; the six comparison states; dismissal as context and not as suppression; "incomplete scan" as its own result.
**Do not borrow:** model-only discovery as the only layer. Nothing guarantees that every endpoint was looked at.

Sources: https://openai.com/index/introducing-aardvark/ (2025-10) · https://openai.com/index/codex-security-now-in-research-preview/ (2026-03) · https://openai.com/index/why-codex-security-doesnt-include-sast/ (2026-03) · https://learn.chatgpt.com/docs/security and its sub-pages (checked 2026-12)

---

## 2. Anthropic Claude Security, and the open-source claude-code-security-review

| Item | Content |
|---|---|
| Maker, type | Anthropic. Hosted product: commercial, public beta, Claude Enterprise only. GitHub Action: MIT [opened] |
| Checked | 2026-12 |
| Input | Hosted: a project of up to 8 repositories, each in scope or context only. Action: the diff of a PR [opened] |
| Output | Findings with severity and explanation, fix session, API/MCP/webhooks; Action: PR comments [opened] |
| Price | Direct token cost, no platform fee. Launch credit up to $25,000 a month for two months, until 2026-12-31 [opened] |

**Architecture, hosted** [opened]
1. Claude writes a threat model, then runs a deep baseline scan.
2. New commits get an incremental scan, chosen by risk.
3. Several verification stages: the model examines each finding again and tries to prove or disprove it.
4. Severity is judged against the threat model and a knowledge base. People can edit both.
5. "Fix" opens a coding session. Nothing is applied without human approval. Open findings are checked again when the code changes.
6. Main model: a Claude Mythos model; other models do simple sub-steps.

I found no public statement that hosted findings are proved by running an exploit. Its verification is described as reasoning [not found].

**Architecture, GitHub Action** [opened]: diff → prompt → Claude Code audit → fixed filter rules plus a second model call to remove false positives → PR comments. It excludes denial of service, rate limiting, resource exhaustion, generic input validation without shown impact, and open redirect. An organisation that needs these classes must cover them in another way.

**Results**

| Number | Test set, who measured, date | Label |
|---|---|---|
| 500+ vulnerabilities in open-source projects | Anthropic, 2026-02; no precision or recall | [vendor-claimed] |
| Over a million vulnerabilities at thousands of organisations | Anthropic, 2026-10; no precision | [vendor-claimed] |
| P 63.6%, R 12.2%, F1 20.4%, $72.55 per TP (Opus 4.8) | Semgrep's own corpus; Semgrep (competitor); 2026-06 | [vendor-claimed] |
| P 80.1%, R 13.9%, F1 23.7% (Mythos) | 275 IDOR labels, 4 repositories; Semgrep; 2026-08 | [vendor-claimed] |
| 44% of reports were false positives (Mythos, real code) | Comcast, retold by Harness, 2026-09. This is the model, not necessarily this product | [secondary] |

**Known failures:** Checkmarx tested the `/security-review` command (2025-09, competitor, cases only and no rates) [opened]
- It missed a remote code execution through a pandas query. The model wrote a weak test, the test failed, and the model concluded that the finding was false.
- A comment that called the code a safe demo changed its judgement.
- With a payload split over files, the reviewer's own test executed the payload, after the user confirmed.

**Admitted limits** [opened]
- Scans are stochastic by design.
- Not available with zero data retention; turning on customer-managed keys turns the product off.
- It may only scan code that the company owns or has rights to.
- The Action's README says it is not hardened against prompt injection and should only review trusted PRs.
- The blog and the help page disagree on a bug that returns: one says it reopens automatically, the other says it normally appears as a new finding.

**Borrow:** a separate step that tries to disprove each finding; "context only" repositories; severity from an editable threat model.
**Do not borrow:** running the Action on PRs from outside contributors with secrets present; treating a failed self-written test as proof of a false positive.

Sources: https://www.anthropic.com/news/claude-code-security (2026-02) · https://claude.com/blog/claude-security-public-beta (2026-04) · https://claude.com/resources/articles/claude-security-now-scans-continuously-and-tracks-fixes (2026-10) · https://support.claude.com/en/articles/14661296-use-claude-security (checked 2026-12) · https://github.com/anthropics/claude-code-security-review (checked 2026-12) · https://checkmarx.com/zero-post/bypassing-claude-code-how-easy-is-it-to-trick-an-ai-security-reviewer/ (2025-09)

---

## 3. Google CodeMender (with OSS-Fuzz and Big Sleep)

| Item | Content |
|---|---|
| Maker, type | Google DeepMind / Google Cloud. Commercial preview since 2026-07; separate OSS-Fuzz beta [opened] |
| Checked | 2026-12 |
| Input | Source code; in the OSS-Fuzz version, a fuzzer crash [opened] |
| Output | Verified finding and a patch for human review [opened] |
| Price | [not found] |

**Architecture** [opened]
- A Gemini agent with a debugger, code browser, static and dynamic analysis, differential testing, fuzzing and constraint solvers.
- Special agents check the work: one criticises the difference between old and new code, one judges whether behaviour stayed the same. Compile or test failures go back to the agent.
- Cloud version: Scan → Verify (builds and runs an exploit in an isolated sandbox that the customer manages) → Remediate → a developer approves. C/C++, Go, Java, Python, Ruby, Rust, TypeScript.
- OSS-Fuzz version: starts from a crash, explores several hypotheses in parallel, tests that the patch compiles, stops the crash and breaks no functional test. C/C++ memory safety only. Google engineers review every patch during the beta. Projects that restrict AI code are respected.
- It also rewrites code to remove a class of bugs, for example bounds annotations in libwebp.

**Results:** 72 security fixes accepted upstream in six months, in projects of up to 4.5M lines (Google, 2025-10) [vendor-claimed]. The number of attempts is not given, so no success rate can be calculated.

**Admitted limits** [opened]: people review all patches. Google itself writes that purely agentic scanners often have many false positives, and that continuous scanning with a frontier model is too expensive for most projects.

**Big Sleep** [secondary]: first 20 vulnerabilities announced 2025-08, human expert before each report. No 2026 total or FP rate [not found].

**Borrow:** start from a finding that is already proved (a crash); separate judges for "fixes the bug" and "keeps the behaviour"; remove a bug class and not only one bug.
**Do not borrow:** an LLM judge as the only check of equal behaviour.

Sources: https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/ (2025-10) · https://cloud.google.com/blog/products/identity-security/find-and-fix-software-vulnerabilities-with-codemender (2026-07) · https://blog.google/security/from-finding-to-fixing-reducing-maintainer-burden-with-automated-patches/ (2026-07)

---

## 4. Semgrep Assistant and Semgrep Multimodal

| Item | Content |
|---|---|
| Maker, type | Semgrep, commercial [opened] |
| Checked | 2026-12 |
| Input | Code, SAST findings, organisation "Memories", uploaded threat models and design documents [opened] |
| Output | Triage verdict with reason, fix suggestion, new findings [opened] |
| Price | Free for up to 10 contributors. Then Code $30, Supply Chain $30, Secrets $15 per contributor per month; paid team plan includes 20 AI credits per developer per month [opened] |

**Architecture, triage (Assistant)** [opened]
- The model receives rule metadata, earlier decisions for the same rule, examples that should and should not match, Memories, and a few dozen lines around the finding and each data-flow step.
- "Is it a false positive?" and "explain the true positive" are **two separate prompt chains**. Only the first can act. When it is not confident it leaves the finding for a person.
- Semgrep holds accuracy fixed and lets coverage vary. A better model means that more findings are handled, not that the error rate moves.

**Architecture, detection (Multimodal)** [opened]
1. Static analysis lists endpoints, sources and sinks. This step is stable between runs.
2. It builds a slice for each candidate: functions, call path, data flow, surrounding checks.
3. The model judges one slice at a time.
4. Results are deduplicated and filtered.
5. Later scans only judge code that a change affects.

**Results: triage**

| Number | Who, when | Label |
|---|---|---|
| Agreement with its researchers: 96% on true positives, **41% on false positives** (before tuning 91% and 25%); 2,000+ labelled findings | Semgrep, 2025-01 | [vendor-claimed] |
| About 60% of new SAST findings triaged; users who audit agree more than 96% of the time | Semgrep, 2025-09 | [vendor-claimed] |

- The well-known "96%" of 2025-01 covers true positives only.
- Semgrep also found that user feedback suggested over 90% agreement while careful labelling gave about 55%. **Thumbs-up data is biased.** The 2025-09 figure is again user agreement.

**Results: detection**

| Detector (2026-06, Semgrep's corpus) | F1 | P | R | Cost per TP |
|---|---|---|---|---|
| Multimodal with Opus 4.8 | 53.5% | 69.4% | 43.5% | $0.62 |
| Opus 4.8, guided prompt | 21.4% | 71.4% | 12.6% | $0.77 |
| GPT 5.5, guided prompt | 16.3% | 68.8% | 9.2% | $0.68 |
| Claude Security (Opus 4.8) | 20.4% | 63.6% | 12.2% | $72.55 |

- 2026-08, 275 IDOR labels in 4 repositories: Multimodal R 59.9%, P 57.5%, F1 57.1%. [vendor-claimed] The harmonic mean of those two values is 58.7%; the page does not explain the averaging.
- 2026-05: 8.2 times more true positives than Opus 4.6 and FP rate 19% against 41%, on 90+ vulnerabilities in 4 repositories. In 2026-06 the advantage was 3.5 times, after the baseline prompt improved. **The advantage over a "bare model" depends on how well the bare model was prompted.**

**Self-audit, 2026-07** [opened, vendor's own data]: 27 real IDORs in its hardest repository. Four were found by all five models; 19 (70%) by none. Five models together reached 29.6% against 26% for the best one. Multimodal recovered 2 of the 19. Adding models therefore adds little when they share the same blind spot.

**Borrow:** program lists, model judges; asymmetric triage; fixed accuracy with variable coverage; the audit methods (patch the bug and see whether the finding disappears, rename identifiers, add safe look-alikes, repeat runs).
**Do not borrow:** quoting agreement on true positives as overall accuracy.

Sources: https://semgrep.dev/blog/2025/building-an-appsec-ai-that-security-researchers-agree-with-96-of-the-time/ (2025-01) · https://semgrep.dev/blog/2025/semgrep-is-confidently-handling-60-of-all-triage-for-users-without-reducing-coverage (2025-09) · https://semgrep.dev/blog/2026/operationalizing-ai-powered-detection/ (2026-05) · https://semgrep.dev/blog/2026/3-5x-more-true-positives-how-we-benchmark-ai-powered-detection/ (2026-06) · https://semgrep.dev/blog/2026/grounded-or-gamed-we-audited-our-own-cyber-benchmark (2026-07) · https://semgrep.dev/blog/2026/idor-detection-benchmark-semgrep-multimodal (2026-08) · https://semgrep.dev/pricing (checked 2026-12)

---

## 5. Atlantis (Team Atlanta) and Buttercup (Trail of Bits): AIxCC systems

| Item | Atlantis | Buttercup |
|---|---|---|
| Result in AIxCC final, 2025-08 | 1st | 2nd |
| Licence | Source is public; GitHub does not recognise a standard licence. Read the licence file before use [opened: GitHub API, 2026-12] | AGPL-3.0 [opened: GitHub API, 2026-12] |
| Last push | 2025-11 | 2026-11 |
| Input | C or Java project with an OSS-Fuzz style build and fuzzing harnesses | Same. The harnesses must already exist |
| Output | PoV, patch, assessment of a SARIF report | PoV, patch |
| Resources | Kubernetes cluster | Minimum 8 cores, 16 GB memory, 100 GB disk [opened] |

**Architecture, Atlantis** [opened]
- One manager per project handles build, budget, PoV checks, deduplication and submission. A model proxy gives each module its own budget.
- Three finders work independently: C (several fuzzers, model-written seeds, directed fuzzing), Java (CodeQL finds sinks, then directed fuzzing and concolic execution), and multi-language (agents read the harness, build a call graph, pick candidates and write inputs).
- The call graph comes from program analysis tools, so that the model cannot invent functions.
- Patching uses several independently built agents. A rule program outside the agents decides: it compiles, the PoV no longer works, only source files changed, the harness is untouched.
- A PoV for a change must not crash the version before the change.
- It submits a patch only together with a PoV.

**Architecture, Buttercup** [opened]: orchestrator → fuzzing with model-written seeds → program model (tree-sitter and CodeQuery) → patcher with seven agents that repeats until the PoV and its duplicates fail and functions still work. It uses cheaper, non-reasoning models.

**Results: final round, scored by the organiser, table from arXiv 2509.14589** [opened]

| Team | Score | Accuracy | Found (of 70) | Correct patches | Total spend |
|---|---|---|---|---|---|
| Team Atlanta | 392.76 | 91.27% | 43 | 31 (72.1%) | $103.3K |
| Trail of Bits | 219.35 | 89.33% | 28 | 19 (67.9%) | $39.6K |
| Theori | 210.68 | 44.44% | 34 | 20 (58.8%) | $31.8K |
| 42-b3yond-6ug | 105.03 | 89.23% | 41 | 3 (7.3%) | $39.8K |

- All teams (DARPA, 2025-08): 54 synthetic vulnerabilities found and 43 patched out of 63; DARPA later corrected the total from 70 to 63, and the paper still uses 70. Also 18 real vulnerabilities, 11 patches for real ones, about $152 per task, 45 minutes on average to patch. [opened]
- **Passing checks is not being correct:** Atlanta's patches passed automatic checks for 42 vulnerabilities; 31 scored after manual inspection. Typical wrong patches removed the function or caught every exception.
- The best single patch agent produced patches for 29, the whole group for 42. This count is of patches that passed automatic checks.
- **Static "unreachable" is not proof.** On the team's benchmark, the static call graph reached 28 of 31 known bugs in C (90%). In Java CodeQL alone reached 20 of 57 (35%), and CodeQL plus SootUp 45 of 57 (79%).

**Limits:** C and Java only; harness needed; most vulnerabilities were injected for the contest; no web or business logic.

**Borrow:** no patch without a PoV; acceptance rules in a program outside the agent; several different patchers; a budget for each module; deduplication by testing whether an existing patch already stops the new PoV.
**Do not borrow:** the full system for an ordinary business application. Without harnesses it has nothing to work with.

Sources: https://arxiv.org/abs/2509.14589 (2025-09) · https://www.darpa.mil/news/2025/aixcc-results (2025-08, corrected later) · https://github.com/trailofbits/buttercup (checked 2026-12) · https://blog.trailofbits.com/2025/08/08/buttercup-is-now-open-source/ · https://blog.trailofbits.com/2025/08/09/trail-of-bits-buttercup-wins-2nd-place-in-aixcc-challenge/ (2025-08)

---

## 6. GitHub Copilot Autofix and agentic autofix

| Item | Content |
|---|---|
| Maker, type | GitHub, commercial. Agentic version in public preview since 2026-07 [opened] |
| Checked | 2026-12 |
| Input | CodeQL alert; the agentic version also takes third-party alerts [opened] |
| Output | Patch suggestion; agentic version: draft PR, typically in 2-4 minutes [opened] |
| Price | Classic: no Copilot subscription needed. Agentic: Code Security/GHAS plus a Copilot licence with cloud agent, AI credits and Actions minutes [opened] |

**Architecture, classic** [opened]
1. Builds a prompt from the alert, code around source, sink and flow path, the first lines of each file, and the rule's help text.
2. The model returns "before" and "after" blocks, not a diff, because models make line-number errors.
3. A program matches the blocks, parses the result, and checks names and types. New dependencies are checked for existence, known vulnerabilities and malware.
4. The model may only edit code that it was shown.

**Architecture, agentic** [opened]: explores files → proposes a fix → runs the original analysis again → repeats → opens a draft PR.

**Evaluation harness** [opened]: a fix counts only if the alert is gone, no new alert appears, syntax is valid and test results are unchanged. The set grew from 1,400+ alerts (2024) to 2,300+.

**Results:** GitHub says that the success rate tripled and compute fell 6 times, and gives **no absolute success rate** [vendor-claimed]. An older statement that over two-thirds of supported alerts were fixed with little or no editing is [secondary]. Independent success rate [not found].

**Admitted limits** [opened]: not deterministic; partial or misleading fixes; changed behaviour; invented dependencies; weaker when code and comments are not in English (relevant for Chinese code bases); large files are cut.

**Borrow:** the four-part success test; before/after blocks; limits on what can be edited; dependency checks.
**Do not borrow:** "the alert is gone" as proof. A patch can hide the flow from the analyser and leave the bug. Nothing replays an exploit.

Sources: https://github.blog/engineering/fixing-security-vulnerabilities-with-ai/ (2024-02) · https://docs.github.com/en/code-security/responsible-use/security-and-quality-ai-features (checked 2026-12) · https://github.blog/changelog/2026-07-10-agentic-autofix-for-code-scanning-alerts-in-public-preview/ (2026-07)

---

## 7. Snyk Agent Fix

| Item | Content |
|---|---|
| Maker, type | Snyk, commercial [opened] |
| Checked | 2026-12 |
| Input, output | Snyk Code finding → fix [opened] |
| Price | Not checked |

**Architecture** [opened]: when a fix is needed, the system retrieves the most relevant expert-written fixes for that weakness from a database of more than 35,000 items and puts them in the prompt as examples. The model can be replaced. Earlier versions used a fine-tuned StarCoder model; production now uses Claude Opus 4.7. The post does not describe the agent loop or sandbox.

**Results** (Snyk, 2026-08) [vendor-claimed]. "About 150" samples; the language counts add up to 143. Each sample has one hidden test that fails while the vulnerability exists and one hidden test for normal function. First attempt only.

| Configuration | Secure and functional |
|---|---|
| Gemini 3.1 Pro | 74.2% |
| Claude Sonnet 4.6 | 72.4% |
| Claude Opus 4.6 | 74.6% |
| Sonnet 4.6 + Snyk examples | 82.5% |
| Opus 4.6 + Snyk examples | 85.4% |
| Earlier StarCoder model | 72.4% on rules it supports; 54.9% on all rules |

**Admitted limits** [opened]: single files with one vulnerability; three languages; two runs; differences under two points mean little. The samples were found by Snyk Code, so they favour classes that Snyk knows.

**What it means:** even on easy, single-file cases about one fix in seven fails with the best configuration, and about one in four for a bare model.

**Borrow:** two hidden tests for each fix, one for security and one for function; a library of the organisation's own approved fixes as examples.
**Do not borrow:** the 85% as an expectation for fixes across files.

Source: https://snyk.io/blog/snyk-agent-fix-remediation-benchmark/ (2026-08)

---

## 8. Endor Labs AI SAST, and Socket (dependencies)

### 8.1 Endor Labs

| Item | Content |
|---|---|
| Maker, type | Endor Labs, commercial; known for dependency reachability analysis |
| Checked | 2026-12 |
| Input, output | Repositories and services → findings with CWE, severity, evidence, fix suggestion [opened] |
| Price | [not found] |

**Architecture** [opened, vendor description]: builds a code graph over repositories and services → adds framework and infrastructure context → follows data flow → checks each candidate against the code, for example for sanitizers → classifies. Every function gets a cheap first look; only interesting ones get deep analysis.

**Results** (Endor's own benchmark, 8 projects, page updated 2026-11) [vendor-claimed]
- Endor: 192 true positives, R 0.435, F1 0.465, 63 findings that no other tool had.
- Codex with GPT-5.5: P 0.859. Claude with Opus 4.7: P 0.718. Both with low recall.
- CodeQL had the best recall of the traditional tools, 0.211.
- On a large Java code base the two agents looked at less than 10% of the security-relevant code.

**Its own criticism** [opened]: the list of true vulnerabilities was pooled from the tools plus manual review; 43% of it was missed by every tool; the spread between runs is not published. Several projects are public teaching applications that models have probably seen.

**Reachability accuracy:** independent data [not found]. The best public warning is Atlantis: static analysis reached only 35-79% of known Java bugs.

**Borrow:** a cheap look at everything and a deep look at a few; a record of which functions were examined.
**Do not borrow:** "unreachable" as a reason to close a finding. Use it to lower priority.

Sources: https://www.endorlabs.com/learn/ai-sast-benchmark-2x-more-real-vulnerabilities (updated 2026-11) · https://www.endorlabs.com/learn/everyone-wins-their-own-benchmark (2026-07)

### 8.2 Socket: malicious packages

**Architecture** [opened, vendor description, checked 2026-12]: every new package version is read at publication → AST analysis picks risky behaviour → a structured LLM workflow scores intent → threat feed → Socket researchers confirm high-impact cases. **AI-detected "potential malware" and human-confirmed "known malware" are different alert types**, and the page shows warning for the first and blocking for the second. The customer sets the policy.

**Results** (arXiv 2403.12196v3, 2024-12; North Carolina State University with three Socket authors, so not independent) [opened]
- 5,115 npm packages, 2,180 of them malicious.
- GPT-4: P 99%, F1 97%. GPT-3: P 91%, F1 94%.
- Static pre-screening cut the files sent to the model by 77.9%, and cost by 60.9% (GPT-3) and 76.1% (GPT-4).
- GPT-4 had the highest false-negative rate of the compared methods. The paper lists hallucination and prompt injection as open problems.
- The paper describes a research workflow with old models. It does not measure today's product.

**Borrow:** the split between "AI suspects, warn" and "person confirmed, block"; static pre-screening.
**Do not borrow:** the 99% as a figure for new attacks. The data set contains known past malware.

Sources: https://www.socket.dev/features/threat-intel (checked 2026-12) · https://arxiv.org/abs/2403.12196 (v3, 2024-12)

---

## 9. STRIDE GPT: threat modelling

| Item | Content |
|---|---|
| Maker, type | Open-source project by Matthew Adams, MIT [opened] |
| Checked | 2026-12, v0.21 |
| Input | Description, diagram image, draw.io file, data-flow diagram, or a code repository [opened] |
| Output | STRIDE threats, attack trees, mitigations, DREAD scores, Gherkin tests; CLI: Markdown, JSON, SARIF, HTML [opened] |
| Price | Free; the user pays for the model. Local models are possible. The README warns that large repositories can be expensive [opened] |

**Architecture** [opened]
- **Web mode:** the model draws a data-flow diagram as editable text. **A person confirms it**, and then it becomes the authoritative system model for all later steps.
- **Repository mode:** a planner divides the code into deployable services → one tool-using agent for each → a synthesis step reports threats that cross services, and their evidence must verify. Each threat has a stable ID.
- A service that hit its call limit is marked unfinished and the whole run partial. Earlier versions wrongly marked it completed.

**Results:** no published accuracy from the project [not found]. Evidence about the type of tool:

| Study | Finding | Label |
|---|---|---|
| Aalborg University master's thesis, 2025-05; IriusRisk, ThreatCanvas, STRIDE GPT on three example systems | Threats were reasonably similar to the manual examples. Mitigations matched less well, risk scores were often consistently too high or too low, and some tools invented assets. Half of six reviewed tools use AI only to draw the diagram. Judged by LLMs, so weak evidence | [opened] |
| ACSE-Eval, arXiv 2505.11565, 2025-05; 100 AWS scenarios, authors from AWS | Compares models on threat identification. It tests models, not products | [opened: abstract] |
| FBK benchmark of six tools against four human baselines | Low relative performance, worst on expert-level threats | [secondary], page refused access |

**Commercial design review (Prime, Clover, Seezo):** only directory descriptions seen [secondary]. Public architecture or independent results [not found].

**Borrow:** a person confirms the system diagram before threats are generated; stable threat IDs; "partial" as an explicit result.
**Do not borrow:** AI-written DREAD or risk scores as a basis for release decisions.

Sources: https://github.com/mrwadams/stride-gpt (checked 2026-12) · https://projekter.aau.dk/projekter/files/782834690/thesis_threats_and_ai.pdf (2025-05) · https://arxiv.org/abs/2505.11565 (2025-05)

---

## 10. Tencent: CodeBuddy Security and the BkCheck study

### 10.1 CodeBuddy Security (云鼎实验室 and Xcheck)

| Item | Content |
|---|---|
| Maker, type | 腾讯云, commercial, released 2026-06-05 [opened] |
| Checked | 2026-12 |
| Input, output | Repository → verified finding, PoC result, fix suggestion, regression result [opened] |
| Price | [not found] |

All facts come from the trade press that retells the vendor, so treat them as [vendor-claimed].

**Architecture**
1. Two engines: an AI audit engine and the static analyser Xcheck. Results are merged and deduplicated.
2. Tasks are chosen from code structure, earlier fixes, attack surface and vulnerability intelligence. One module at a time, many rounds.
3. An independent second review starts from zero: does the code exist, can the path be followed, was a protection overlooked.
4. The AI writes a PoC and runs it in a sandbox.
5. A black-box tool (无境) then attacks the real deployment. If it succeeds, the fix is mandatory; if not, priority goes down.
6. **Confirmed patterns become Xcheck rules**, so the next scan finds them cheaply.
7. Code that may not leave the company in clear text can use a confidential-computing inference service. That service was still invitation-only according to the article.

**Results** [vendor-claimed]
- FP rate below 30% in Tencent's own test; test set not described.
- More than 5,000 vulnerabilities verified automatically by PoC.
- Average per project inside Tencent: 4.6 hours for the scan, 15.7 hours with PoC, 25 confirmed vulnerabilities.
- Recall [not found].

**How Tencent teams use it:** practice differs. Some pipelines scan without blocking. Some teams open tickets only for high severity with high confidence. The scan time makes it unsuitable as a synchronous gate.

**Admitted limits:** noise in microservice interfaces; weak coverage of cloud configuration and some LLM risks; results vary between single runs; giving the model all code at once raised cost and misses. Human review and patch tests are still needed.

**Borrow:** turning confirmed findings into static rules; white-box discovery with black-box confirmation; asynchronous deep scan with a fast rule gate.
**Do not borrow:** lowering priority only because the black-box attack failed. A failed attack can be a problem of the test environment or the tool.

Sources: https://news.aibase.com/zh/news/28698 (2026-06) · https://cn-sec.com/archives/5616708.html (2026-11, repost of 数说安全; the author recommends the product) · earlier design: https://cloud.tencent.com/developer/article/2651904 (2026-04)

### 10.2 BkCheck alarm study

The best numeric evidence from a Chinese company that I found: arXiv 2601.18844 (2026-01) [opened].
- 433 alarms from advertising services: 328 false, 105 true. Null pointer, out of bounds, divide by zero. **These are not web vulnerabilities.**
- LLM plus static path analysis removed 94-98% of the false alarms, accuracy 0.93-0.94.
- Recall of true alarms was 0.86 with DeepSeek, below the 90% that the company expects. It can replace one round of manual review, not all.
- 2.1-109.5 seconds and $0.0011-$0.12 for each alarm, against 10-20 minutes by hand.

**Borrow:** set a minimum recall for true alarms before automatic closing is allowed.

Source: https://arxiv.org/abs/2601.18844 (2026-01)

---

## 11. 长亭 MonkeyScan, and other Chinese systems

| Item | Content |
|---|---|
| Maker, type | 长亭科技, commercial |
| Checked | 2026-12 |
| Input, output | Repository → merged and validated findings |
| Price | ¥39 for 3,000 credits, as quoted in the 2026 article [vendor-claimed] |

**Architecture** [vendor-claimed]: understand the repository → divide by directory, complexity and risk between parallel agents → **check coverage again for gaps on high-risk paths** → deep analysis only for complex candidates → validate → merge.

**Results** (长亭, 2026-08) [vendor-claimed]: 3 Python teaching applications from RealVuln, 74 vulnerabilities.

| Tool | Found | R | P | F2 | Cost |
|---|---|---|---|---|---|
| MonkeyScan | 57 | 77.03% | 59.38% | 72.7 | about ¥35 |
| Codex Security | 35 | 47.30% | 66.04% | 50.1 | about $28.34 |

Weakness: the vendor chose 3 repositories out of a much larger benchmark; they are intentionally vulnerable and public; the metric F2 favours recall.

**Borrow:** a separate coverage check after the first pass.
**Do not borrow:** the comparison as a purchase argument.

Sources: https://aicoding.csdn.net/6a7ed30810ee7a33f29aef77.html (2026-08) · https://aicoding.csdn.net/6a687be8662f9a54cb954003.html (2026-07). Both are reposted vendor content.

**Others, short** (all [vendor-claimed])

| System | Public facts | Missing |
|---|---|---|
| 腾讯朱雀 Blue Team Bot (2026-04) | 33 zero-days, 17 critical or high; XBOW benchmark 102 of 104 | Architecture only in general words |
| 云起无垠 AI 漏洞猎人 (2026-04) | Four agents: project understanding, threat modelling, risk analysis with PoC, report. Over 90% recall on 50 targets; 53 zero-days in 26 targets; over 85% agreement between runs | Test set, precision |
| 默安雳鉴 SAST (2024-07) | Model finds the filter function on the data flow and judges whether it stops known exploits | Any result |

Sources: https://matrix.tencent.com/en/2026/04/09/discovering-33-zero-day-vulnerabilities-a-glimpse-into-the-second-half-of-security-attack-and-defense · https://cloud.tencent.com/developer/article/2650334 · https://rivers.chaitin.cn/blog/cq94pgh0lnechd243vg0

---

## 12. Vulnerability prioritisation and remediation

I found no product in this group with public architecture **and** measured production results. The nearest public designs are Codex Security's import of scanner findings (section 1) and CodeMender's link with Wiz (section 3).

**Academic evidence**, arXiv 2510.18508 (2025-10, Macquarie University and others) [opened]
- Four LLMs, twelve prompt types, 384 real vulnerabilities, over 165,000 queries, compared with public SSVC labels.
- Best F1 by decision point, always Gemini: exploitation 0.79, automatable 0.66, technical impact 0.65, **mission and wellbeing 0.43**.
- All models predicted too much risk. Claude, DeepSeek and ChatGPT gave more false positives than correct results. The authors conclude that the models cannot replace experts yet.

**Meaning for design:** the model is weakest where the answer depends on the business. Take asset importance and exposure from the asset inventory, exploitation from KEV and EPSS, and let a decision table compute the priority. Use the model to collect evidence and explain. (This is my conclusion, not the paper's.)

[secondary] A conference talk reports that EPSS beat three general LLMs on 50,000 CVEs. Original data not opened.

Source: https://arxiv.org/abs/2510.18508

---

## 13. Comparisons of several tools, and what is wrong with them

| Benchmark | Who | Test set | Main numbers | What is wrong with it |
|---|---|---|---|---|
| RealVuln v1, arXiv 2604.13764, 2026-04 | Kolega.Dev, tests its own product | 26 intentionally vulnerable Python repositories, 676 vulnerabilities, 120 traps, 15 scanners | Kolega F3 73.0 (P 0.388, R 0.809). Sonnet 4.6 F3 51.7 (P 0.785, R 0.498). Semgrep 17.7, Snyk 17.4, SonarQube 7.1 | **The winner depends on the metric:** with F1, Sonnet 4.6 leads 60.9 to 52.4. F3 gives recall nine times the weight of precision. Public teaching code. Version 4.0 (2026-11) has 208 repositories, still intentionally vulnerable |
| Fluid Attacks, 2026-08 | Vendor, tests its own product | 100 real, 100 decoys; SQL injection and XSS; 52 code bases | Own tool R 0.72, P 0.52, fooled by 66 of 100 decoys. Codex R 0.09, P 0.82. Claude Code R 0.08, P 1.00 | Half real, half decoy is not a real ratio. The agents got one prompt for a whole repository. The same product fell to R 0.47 and 0.19 with two larger models |
| Endor Labs, 2026-11 | Vendor, tests its own product | 8 projects | Section 8 | Truth pooled from the tools; teaching apps included |
| Semgrep, 2026-06 and 2026-08 | Vendor, tests its own product | Own corpus; 4 repositories, 275 labels | Section 4 | Mostly authorisation bugs, which its design targets |
| Harness LLMScanBench, 2026-09 | Vendor, tests its own product | WebGoat, Juice Shop, OWASP BenchmarkJava | WebGoat: GPT-5.5 R 26.5%, Opus 4.8 R 16.2%. BenchmarkJava: R 100% against 1.1%. Opus on WebGoat, same code three times: 16.2%, 19.7%, 35.5% | BenchmarkJava **ships its answer key in the scanned repository**. Harness says this itself |
| Snyk VulnBench JS, 2026-06 | Vendor | JavaScript snippets | Best model F1 75.4% (P 91.5%, R 68.0%). Nearly 50% of the reports that only a model made appeared in 1 of 5 runs | The truth is Snyk's own findings, so Snyk scores 100% by definition. Snyk says so |
| Project-scale study, arXiv 2601.19239, 2026-01 | Academic | 222 known vulnerabilities; 385 warnings from 24 projects read by hand | LLM-based recall 21.09% (C/C++), 33.82% (Java). **False discovery rate 85.3% for the best tool.** Up to 4,638 minutes for a project | Research prototypes, not commercial products. At most 10 warnings per tool and project |
| Sifting the Noise, arXiv 2601.22952, 2026-01 | Academic | Agents filter SAST alerts | OWASP Benchmark FP rate from over 92% to 6.3% at best; up to 93.3% of FPs identified on real CodeQL alerts | Best cases. Strong filtering also removed real vulnerabilities; the result depends on model and CWE |
| SastBench, arXiv 2601.02941, 2026-01 | Academic | Real CVEs as positives, filtered SAST findings as negatives | A model without tools was almost as good as a simple agent | Negatives are approximate; the authors admit label noise |
| Block benchmrk, 2026-04 | A user of scanners; open tool | Small planted repositories with decoys; 18 runs, about $18 | The prompt with the best F1 (0.8788) had the worst recall on must-find bugs (0.9231 against 1.0000) | Small. Location matching counted one correct CodeQL finding as missed |

**Seven recurring faults**
1. The publisher sells one of the tools, and usually wins.
2. Teaching applications are in the training data, and some contain the answers.
3. The truth list is pooled from the tools, so bugs that nobody found do not count.
4. The metric is chosen after the design: F1, F2 and F3 give different winners.
5. One run, no spread.
6. The bare model gets a weak prompt.
7. Cost and human checking time are missing or measured differently.

**How an enterprise can test instead** (my conclusion from the sources)
- Use its own closed vulnerabilities, checked out at the commit before the fix, plus the fixed version as a negative.
- Add safe look-alikes. Keep labels outside the scanned repository (Block).
- Use a must-find list with its own pass line, not only an average.
- Run at least three times and report the lowest and highest result.
- Score with a program, not with an LLM.
- Record cost and human minutes for each confirmed vulnerability.

Sources: https://arxiv.org/abs/2604.13764 · https://realvuln.com/ · https://fluidattacks.com/blog/ai-sast-vs-coding-agents-benchmark · https://www.harness.io/blog/llmscanbench-q3-2026-choosing-the-right-approach-for-ai-vulnerability-discovery · https://snyk.io/blog/snyk-vulnbench-js-1-0-llm-security-review-repeatability/ · https://arxiv.org/abs/2601.19239 · https://arxiv.org/abs/2601.22952 · https://arxiv.org/abs/2601.02941 · https://engineering.block.xyz/blog/proof-not-promises-evaluating-code-scanner-efficacy

---

## 14. Product comparison

| Product | Who decides where to look | How a finding is checked | How a fix is checked | Human step | Strongest evidence | Main gap |
|---|---|---|---|---|---|---|
| Codex Security | Model, with threat model | Runs it in a sandbox | Scan again; patch checker | Reviews draft PR | Vendor 92%; competitor R 11.3% | Coverage not guaranteed |
| Claude Security | Model, with threat model | Model tries to disprove it | Check again on change | Approves the fix | Competitor P 80.1%, R 13.9% | No public proof by execution |
| CodeMender | Fuzzer crash, or model | Runs an exploit | Compile, crash, tests, LLM judges | Reviews every patch | 72 fixes upstream | No denominator |
| Semgrep | **Program lists, model judges** | Slice and filters | Not studied | Handles uncertain findings | R 43.5-59.9%, own test | Own benchmark |
| Atlantis / Buttercup | Fuzzers, static analysis, agents | **PoV required** | PoV fails, tests pass | None in the contest | **Scored by organiser:** 31 of 43 patched correctly | C/Java, needs harness |
| Copilot Autofix | CodeQL | Not its task | Alert gone, no new alert, tests | Reviews PR | No absolute rate | No exploit replay |
| Snyk Agent Fix | Snyk Code | Not its task | Two hidden tests (benchmark only) | Not described | 85.4%, own test | Single-file samples |
| Endor AI SAST | Program graph, then model | Check against code | Not studied | Not described | R 0.435, own test | Own benchmark |
| Socket | Static pre-screen | Model, then researcher | Does not apply | **Confirms before "known malware"** | P 99% (2024 paper, co-authored) | Old models, known malware |
| STRIDE GPT | Planner divides by service | Evidence must verify (cross-service) | Does not apply | Confirms the diagram | Small thesis | No accuracy data |
| CodeBuddy Security | Task list, plus Xcheck | Second review, PoC, black-box attack | Regression check | Reviews | FP below 30%, own test | Recall not public |
| MonkeyScan | Divides by risk, checks gaps | Validation step | Not described | Not described | R 77.03%, own test | 3 teaching apps |

### Design to take from all of them

1. A program lists what must be examined and records what was examined.
2. A model judges one item at a time with a complete slice of context.
3. A second, independent step tries to disprove the finding.
4. A sandbox tries to trigger it. Results: proved, not proved, could not test. Only the first is certain.
5. A fix must pass: exploit fails, hidden function test passes, no new alert, only allowed files changed.
6. A program outside the agent decides on these conditions, and a person approves the merge.
7. Confirmed bugs become static rules and test cases.
8. The reviewer is itself a target: no secrets, no open network, and code comments are not trusted.

---

## 15. Not found or not done

**Not found**
- An independent head-to-head of commercial AI code-security products.
- Absolute success rate of Copilot Autofix, from GitHub or others.
- CodeMender: price, number of attempts, 2026 total, technical report.
- Big Sleep: 2026 total and false-positive rate.
- Recall of CodeBuddy Security; any public accuracy data for 奇安信代码卫士, 悬镜灵脉, 默安雳鉴.
- Adoption rates of AI security fixes at 蚂蚁 or 字节. The public 字节 papers (BitsAI-CR, BitsAI-Fix) cover code review and lint; seen only as [secondary].
- Architecture or results for Prime, Clover and Seezo.
- Independent accuracy of Endor or Socket reachability.
- Production results for LLM-based vulnerability prioritisation.

**Not done**
- 华为 and 海云安 were not searched separately.
- ZeroPath, Corgea, depthfirst, XBOW's code product and Checkmarx's own product were not studied.
- Snyk's price was not checked. The text of the Atlantis licence was not read.

**Could not open**
- FBK benchmark of threat-elicitation tools and the AI Now "Friendly Fire" brief (access refused).
- One CSDN article behind a verification page. It was not bypassed.
- Endor's reachability documentation (404).

**Contradictions in the sources**
- AIxCC total: DARPA now says 63 synthetic vulnerabilities, the Atlantis paper says 70.
- OpenAI and AISLE both claim CVE-2025-15467 and CVE-2025-11187, so CVE counts of different vendors overlap and must not be added.
- Claude Security: blog and help page differ on how a returning bug is shown.
