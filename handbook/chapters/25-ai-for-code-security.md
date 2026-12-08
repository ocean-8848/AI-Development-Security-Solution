# 25 AI 赋能代码安全

> 适用范围：本章适用于准备在安全开发生命周期（SDL）中使用 AI 的团队：威胁建模、代码评审、漏洞挖掘、修复和漏洞管理。
> 责任角色：应用安全负责人（主责）；研发、研发效能、产品（协同）
> 关联章节：[22 AI 赋能安全](22-ai-for-security.md)、[05 AI 辅助研发](05-ai-assisted-development.md)、[14 AI 辅助安全审计](14-ai-assisted-security-audit.md)、[20 产研全流程安全](20-product-lifecycle.md)、[23 AI 赋能安全测试](23-ai-for-security-testing.md)

## 1. 概述

截至 2026 年 12 月公开资料：

| 工作 | AI 做到了什么程度 | 建议 |
|---|---|---|
| 代码评审、漏洞挖掘 | 多家公司在生产中使用。报告的多数成立，但是漏掉很多 | 程序列出要看的位置，模型逐个判断 |
| 静态告警过滤 | 有效 | 抽查被过滤的告警 |
| 写修复 | 能写，经常看起来正确、实际错误 | 四项证据（3.4 节） |
| 威胁建模 | 能起草，准确度的证据少 | 人先确认系统图 |
| 漏洞排序 | 模型不适合直接打分 | 公式排序，模型找事实 |
| 只靠 AI 的发布门禁 | 不可用 | 确定性策略决定 |

**最重要的一句话：AI 报告"没有发现"，不等于安全。** 一家厂商审查了自己最难的一个仓库：27 个真实的越权漏洞中，19 个没有被五个模型中的任何一个找到。五个模型合在一起，只比最好的一个多找到一个。[来源 1](https://semgrep.dev/blog/2026/grounded-or-gamed-we-audited-our-own-cyber-benchmark)

![程序列出要看的位置，AI 一次看一处，换一个 AI 反驳，在隔离的地方证明，最后由人合并](../figures/codereview.svg)

读图要点：

- 看哪里由程序决定。只让 AI 自己找，没有人知道它漏看了哪里。
- 一次只看一处，并给出完整的上下文。
- "没有证明"分成两种：证明不成立，和没有条件证明。
- 局限：图中的每一步都会漏。确认过的漏洞要变成规则，下次由便宜的工具找到。

> 🎯 打个比方：AI 像一位很聪明、但是凭兴趣翻书的校对。他指出的错误多数是对的，可是没有从第一页看到最后一页。给他一份目录，要求每一页都签字，漏掉的就少。类比的局限：校对漏掉错字，读者能自己发现；漏洞由攻击者发现。

## 2. 现状和困境

| 困境 | 证据 |
|---|---|
| 查得准，查不全 | 竞争对手的一次测试，4 个仓库、275 个人工标注：Claude Security 找到 13.9%，Codex Security 找到 11.3%，测试方自己的产品找到 59.9%〔自报〕[来源 2](https://semgrep.dev/blog/2026/idor-detection-benchmark-semgrep-multimodal) |
| 大仓库只看了一小部分 | 一个大型 Java 仓库中，两个模型查看的安全相关代码不到 10%〔自报〕[来源 3](https://www.endorlabs.com/learn/ai-sast-benchmark-2x-more-real-vulnerabilities) |
| 每次结果不同 | 同一份代码扫描三次，找到 16.2%、19.7% 和 35.5%〔自报〕[来源 4](https://www.harness.io/blog/llmscanbench-q3-2026-choosing-the-right-approach-for-ai-vulnerability-discovery) |
| 通过检查的修复仍然错误 | 见 3.4 节 |
| 修复跟不上发现 | 见 3.6 节 |
| 评审工具自己也是攻击面 | 见 3.5 节 |

### 2.1 国内公司的公开数据

都是公司自己的数据〔自报〕，口径不同，不能互相比较。

| 公司 | 任务 | 结果 |
|---|---|---|
| 腾讯云鼎实验室（[来源 5](https://cloud.tencent.com/developer/article/2685093)） | 同一项目的代码扫描 | 规则得到 219 个发现，大模型单独只得到 28 个。所以两者并行 |
| 携程 [来源 6](https://mp.weixin.qq.com/s/9Ud5ZJdxcmWfduhkEYT3_g) | 白盒越权检测 | 加入能读公共鉴权代码的 Agent 后，精确率从 23% 到 51% |

两个例子有一个共同点：大模型增加的价值在"理解授权逻辑"，不在替代规则扫描。

## 3. 方案

### 3.1 按阶段选择

| SDL 阶段 | 适合的形式 | 理由 | 控制和组件 |
|---|---|---|---|
| 需求、威胁建模 | Skill 读取架构资料，人签字 | 给出真实架构后，精确率明显提高；证据还少 | PDL-04、PDL-05；K24 |
| 设计评审 | 带内部知识的应用，按风险分流 | 低风险的自动通过，高风险的交给人 | PDL-05；K24 |
| 编码 | 简短的规则或 Skill，加 Hook | 只有规则不可靠；Hook 每次都执行 | DEV-02、DEV-05；K13 |
| 代码评审 | CI 中的固定流水线，不给密钥 | 输入有边界；注入的后果有限 | PDL-14、OUT-07；K23 |
| 静态告警过滤 | 固定流水线；跨文件的问题交给 Agent | 抽查被过滤的告警 | AUD-07、AUD-13；K20 |
| 依赖可达性 | 依赖扫描工具加 Agent；"不受影响"由人确认 | 最好的模型 F1 约 80%，不够自动关闭 [来源 7](https://arxiv.org/abs/2609.08040) | SCM-10 |
| 模糊测试 | 模糊测试工具为主，Agent 编写测试入口 | 崩溃是证据；错误的入口会造成假崩溃 | AUD-10 |
| 动态测试 | 隔离环境中的 Agent，加独立验证 | 需要探索，也需要证明 | AUD-18 至 AUD-24；K14、K15 |
| 修复 | 沙箱中的 Agent 提出变更，另一个验证者检查，人合并 | 看起来正确的错误修复很常见，见 3.4 | DEV-07、DEV-14、PDL-10 |
| 发布门禁 | 确定性策略，AI 只提供证据 | 模型多次运行的结果不同 | AUD-09、PDL-19 |
| 漏洞管理 | 流水线加 Skill：去重、找负责人、核对修复 | OpenAI 的发现中 37% 是重复的，合并不等于已部署（[来源 8](https://openai.com/the-defense-factory/)） | AUD-15、AUD-16 |

### 3.2 六种实现形式

| 形式 | 它是什么 | 适合 | 不适合 | 公开的例子 |
|---|---|---|---|---|
| 固定流水线 | 代码决定步骤，模型只填空 | 数量大、步骤固定、要重放 | 需要探索的任务 | 腾讯云鼎实验室：规则引擎和 AI 引擎并行，再隔离复核 [来源 5](https://cloud.tencent.com/developer/article/2685093) |
| Agent | 模型自己选择下一步和工具 | 跨文件推理、复现漏洞、写修复 | 门禁和批量判断 | Google Chrome：查找 Agent 加独立上下文的批评 Agent [来源 9](https://blog.google/security/chrome-stronger-with-every-update/) |
| Skill | 一个目录：`SKILL.md` 写步骤，附带脚本和参考资料 | 把专家的方法交给任何编码 Agent；按需加载 | 强制执行。Agent 可以不用它 | [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill)（MIT）、[trailofbits/skills](https://github.com/trailofbits/skills)（CC BY-SA 4.0） |
| 规则文件 | `CLAUDE.md`、`AGENTS.md` 中的长期说明 | 几条本仓库特有的约定 | 长清单。内容越多，每条的作用越小 | [project-codeguard](https://github.com/cosai-oasis/project-codeguard)（CC BY 4.0） |
| Hook | 编辑、提交或调用工具时，客户端自动运行的程序 | 必须每次执行的检查 | 需要理解业务的判断 | 本仓库 `tools/hooks/`：安装 Skill 和 MCP 前扫描 |
| MCP 服务和 CI 动作 | 把扫描器接给 Agent，或者把 Agent 接进 CI | 共用工具；统一版本 | 读取外部 PR 又持有密钥的场景 | [claude-code-security-review](https://github.com/anthropics/claude-code-security-review)（MIT），说明中写明没有针对提示注入加固 |

**选择的顺序：** 能用规则写清的用规则；步骤固定的用流水线；需要专家方法但由人发起的用 Skill；需要探索的才用 Agent。必须执行的放进 Hook 或 CI，不放进 Skill。

### 3.3 一个可以运行的 Skill

本仓库的 `tools/skills/secure-review/` 是一个代码变更评审 Skill。它按 [22 章](22-ai-for-security.md) 3.1 的结构编写：

| 步骤 | 谁做 | 为什么 |
|---|---|---|
| 确定范围 | Git | Agent 不能自己缩小范围 |
| 变更和密钥检查 | `adss pr-gate`、`adss secrets scan` | 确定性工具先处理已知问题 |
| 阅读授权、状态和金额逻辑 | Agent | 规则工具不擅长这一部分 |
| 反驳每条发现 | 新的子 Agent，看不到原来的推理 | 发现者不验证自己 |
| 核对引文、覆盖和证明文件 | `scripts/check_review.py` | 编造的位置和漏掉的文件不能通过 |
| 决定是否合并 | 人 | AUD-09、DEV-14 |

核对脚本的关键部分（示例，完整代码和测试在仓库中）：

```python
cover = {c.get("file"): c for c in review.get("coverage", [])}
errors += [f"范围中的文件没有覆盖记录：{f}" for f in sorted(scope - set(cover))]   # scope 来自 git diff
if len(q) < 4 or not any(q in t for t in lines[max(0, n - 4):n + 3]):
    errors.append(f"{where}：第 {n} 行附近找不到引文")
```

安装后，在编码 Agent 中要求"对这个分支做安全评审"。在仓库根目录运行：

```bash
claude --plugin-dir ./tools
```

**怎样知道一个 Skill 有用。** 一项研究用 37 个安全 Skill 运行了 14,800 次。只有 15.7% 正确识别了漏洞类别。按失败案例修改 Skill 后，在没见过的漏洞上，完全正确的比例从 6.05% 升到 11.20%。[来源 10](https://arxiv.org/abs/2610.25705) 所以：

1. 准备自己的历史漏洞，每个漏洞有修复前和修复后的版本。
2. 比较三组：没有 Skill、只写一句"注意安全"、使用 Skill。每组运行 3 次（建议值）。
3. 修复后的版本也要检查。仍然报告漏洞就是误报。
4. 从失败中修改 Skill。用没有参与修改的漏洞再测一次。
5. 把 Skill 当作代码：评审、固定版本、只从内部市场安装（SCM-03、SCM-05、K04）。

> 💡 注意：`secure-review` 的核对脚本有自动化测试，但是没有测量使用 Skill 前后的召回率。脚本能证明引文真实，不能证明发现成立。

### 3.4 修复比发现更容易骗人

- 一项对 DARPA 竞赛题目的分析发现，两个基线 Agent 的修复中，37.7% 和 45.6% 通过了全部自动验证，人工检查却认为语义错误。常见原因是压住崩溃，没有处理根因。[来源 11](https://arxiv.org/abs/2602.07666)
- 另一项研究中，通过基本测试的修复，有 40% 以上不能通过开发者随真实修复编写的测试。[来源 12](https://arxiv.org/abs/2603.06858)
- 编码 Agent 看到失败的测试时，85.7% 能修好漏洞。换一个新会话，26.7% 又写出同类漏洞，与从未见过的 Agent 接近。通用的安全编码原则没有消除差距。[来源 13](https://arxiv.org/abs/2611.33519)

所以，接受一个 AI 修复需要四项证据：原来的 PoC 失败；至少两个变体 PoC 也失败；新增一个会在旧代码上失败的回归测试；人能用一句话说明根因。

### 3.5 CI 中的安全 Agent 也是攻击面

| 事件 | 发生了什么 | 教训 |
|---|---|---|
| 2026 年 2 月，Cline [来源 14](https://cline.bot/blog/post-mortem-unauthorized-cline-cli-npm) | 分诊 Issue 的 AI 工作流对任何 GitHub 用户开放，并能运行 Shell。发布凭证失守，未授权的 npm 版本在线约 8 小时 | 读外部内容的任务不能与发布任务共用缓存和凭证 |
| 2026 年 4 月，研究者演示 [来源 15](https://oddguan.com/blog/comment-and-control-prompt-injection-credential-theft-claude-code-gemini-cli-github-copilot/) | PR 标题使安全评审动作把自己的 API 密钥写进评论。三家的 Agent 都受影响 | 评审 Agent 不持有可以外传的密钥 |
| 2026 年 3 月，论文 [来源 16](https://arxiv.org/abs/2603.18740) | 反复修改 PR 描述后，33 个重新引入的漏洞中 32 个骗过 AI 评审 | 评审时不给模型看作者的描述 |

对应的控制：PDL-14、PDL-17、DEV-13、CLD-04。检查工具是 K32。

### 3.6 先修哪个漏洞

**现状和困境：** 发现变快，修复没有变快。Verizon 2026 年的报告显示，已知被利用的漏洞中，企业只完全修复了 26%，前一年是 38%；中位数用时从 32 天到 43 天。[来源 17](https://www.verizon.com/business/resources/T387/reports/2026-dbir-data-breach-investigations-report.pdf) AI 找到更多漏洞，会使队列更长。

- AI 找到的漏洞没有更危险。2026 年上半年，1,061 个由 AI 协助发现的漏洞中，14 个（1.3%）确认被利用，与全部漏洞的比例接近。[来源 18](https://www.vulncheck.com/blog/state-of-exploitation-1h-2026)
- 只按严重程度排序的效率低。修复 CVSS 7 分以上的漏洞，要处理 50.7% 的漏洞，其中约 6% 在随后 30 天有利用活动。用利用预测评分（EPSS）v4，处理约 6%，效率约 47%〔自报〕。[来源 19](https://empiricalsecurity.com/research/introducing-epss-version-4)
- 语言模型不适合直接打分。四个模型对 384 个漏洞按 SSVC 方法给出处理决定，与标准答案的一致性 κ 只有 0.06 至 0.10，接近随机。[来源 20](https://arxiv.org/abs/2510.18508)

**方案：** 公式排序，模型找事实。

| 输入 | 谁提供 |
|---|---|
| 是否已经被利用（KEV）、EPSS 评分 | 公开数据，由程序查询 |
| 是否暴露在外网、数据等级、系统等级 | 资产清单（K01） |
| 有漏洞的代码是否可达 | 依赖扫描加 Agent；"不可达"由人确认（SCM-10） |
| 能否利用 | 渗透测试 Agent 在副本上验证（23 章 3.2） |
| 负责人、重复项、修复草稿 | 模型，附证据 |
| 最后的顺序和期限 | 写在代码中的规则；例外按 GOV-08 |

**落地难点：** 资产清单不完整时，排序没有意义。所以先补齐"在哪里、谁负责、是否对外"三个字段，再买排序工具。公开评分也不覆盖自己写的代码：自研代码的发现没有 CVE，只能靠可达性和验证结果。

### 3.7 这些做法参考了谁

| 做法 | 参考的产品或项目 | 采用了什么 |
|---|---|---|
| 程序列出位置，模型逐个判断 | Semgrep Multimodal；[Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill) | 覆盖账本；没有看的部分写明 |
| 发现和反驳由不同的 Agent 完成 | Cloudflare security-audit-skill；[Trail of Bits skills](https://github.com/trailofbits/skills) | 三种结论；反驳者看不到发现者的理由 |
| 先证明，再修复 | DARPA 竞赛的 Atlantis 和 Buttercup；Google CodeMender | 能触发的输入；验收规则在 Agent 之外 |
| 先确认系统图，再列威胁 | [STRIDE GPT](https://github.com/mrwadams/stride-gpt)；[AWS Threat Composer](https://github.com/awslabs/threat-composer) | 人确认的图是唯一依据 |
| 安装前审查外部组件 | [慢雾科技 Agent 安全审查 Skill](https://github.com/slowmist/slowmist-agent-security) | 来源、文件清单、代码、权限四步 |
| 编码 Agent 不能批准自己 | [GitHub Copilot Agent 的限制](https://docs.github.com/en/copilot/concepts/agents/coding-agent/risks-and-mitigations) | Agent 不能批准和合并（PDL-10） |

### 3.8 拆成三条线：代码漏洞

三条线的规则见 [01 章](01-landscape-threat-model.md) 2.4 节。

| 线 | 做什么 | AI 帮什么，谁来决定 |
|---|---|---|
| ① 卡新增和更新 | 每次合并只看改动的部分。新的高危漏洞不合并；依赖包升级按新包检查 | AI 评审改动，另一个 AI 反驳，规则和人决定 |
| ② 清存量 | 全仓库扫描一次。先按"能从外面到达"和"碰到什么数据"排序，再按每周能修的数量分批 | AI 判断可达性，写修复草稿。测试和人验收 |
| ③ 定期巡查 | 每月重扫。抽查被过滤掉的告警。同类漏洞第二次出现时，写成规则 | AI 从确认的漏洞生成规则草稿，用旧漏洞和正常代码试跑 |

第一周只开 ①。存量告警先不阻断合并，否则团队会要求关掉工具。看两个数字：超期的高危漏洞数，同类漏洞的复发率。

## 4. 典型产品拆解

本节从公开的文档、论文和源代码整理，没有试用产品。

### 4.1 一眼对比

| 产品 | 来源 | 看哪里由谁决定 | 怎样证明发现 | 怎样检查修复 | 最好的公开证据 |
|---|---|---|---|---|---|
| Codex Security | 美国，商业 | 模型，参考威胁模型 | 在沙箱中触发 | 再扫描一次 | 厂商测 92%；竞争对手测 11.3% |
| Claude Security | 美国，商业 | 模型，参考威胁模型 | 模型尝试反驳 | 代码变化时再检查 | 竞争对手测：找到 13.9% |
| CodeMender | 美国，预览 | 模糊测试的崩溃，或模型 | 运行利用程序 | 编译、崩溃、测试、模型裁判 | 72 个修复被开源项目接受 |
| Semgrep Multimodal | 美国，商业 | **程序列出，模型判断** | 切片和过滤 | 没有核对 | 自测：找到 43.5% 至 59.9% |
| Atlantis、Buttercup | 竞赛系统，公开源码 | 模糊测试、静态分析和 Agent | **必须有能触发的输入** | 输入失效，测试通过 | 主办方评分：43 个中 31 个修对 |
| Copilot Autofix | 美国，商业 | CodeQL | 不负责 | 告警消失、没有新告警、测试不变 | 没有公布成功率 |
| Snyk Agent Fix | 商业 | Snyk Code | 不负责 | 两个隐藏测试（测评中） | 自测 85.4%，单文件 |
| Endor Labs AI SAST | 美国，商业 | 程序画图，再由模型看 | 对照代码 | 没有核对 | 自测：找到 43.5% |
| Socket | 美国，商业 | 静态预筛 | 模型判断，再由人确认 | 不适用 | 2024 年的论文，精确率 99% |
| 四个开源审计 Skill | 开源 | 因项目而异，见 4.2 | 另一个 Agent 反驳 | 部分有 | Cloudflare 自测：单次约找到一半 |
| STRIDE GPT | 开源 | 按服务划分 | 人先确认系统图 | 不适用 | 没有准确率 |
| CodeBuddy Security | 中国，商业 | 任务清单加静态引擎 | 复核、沙箱证明、黑盒验证 | 回归检查 | 自测误报低于 30% |
| MonkeyScan | 中国，商业 | 按风险划分，再查遗漏 | 验证步骤 | 没有说明 | 自测：找到 77.03%，三个教学应用 |

**不同行的数字不能互相比较。** 测试集、漏洞类型和测试人都不同。

### 4.2 开源审计 Skill：Cloudflare、Trail of Bits、慢雾和 Anthropic

Skill 是一组写给编码 Agent 的步骤和脚本。它们免费，能直接读到全部设计，适合作为第一步。

| 项目 | Cloudflare security-audit-skill | Trail of Bits skills | 慢雾科技 Agent 安全审查 Skill | Anthropic claude-code-security-review |
|---|---|---|---|---|
| 审什么 | 一个代码仓库 [来源 21](https://github.com/cloudflare/security-audit-skill) | 代码、依赖、流水线、补丁，按任务分成几十个插件 [来源 22](https://github.com/trailofbits/skills) | **准备安装或使用的外部内容**：Skill、MCP、仓库、网页、文档、链上地址和产品 [来源 23](https://github.com/slowmist/slowmist-agent-security) | 一个合并请求的改动 [来源 24](https://github.com/anthropics/claude-code-security-review) |
| 怎样设计 | 六个阶段：侦察、按覆盖账本寻找、反驳、结构化输出、独立核对、报告 | 每个插件解决一个问题。例如 `fp-check` 检查误报，`variant-analysis` 找同类漏洞，`post-patch-validation` 找补丁漏掉的变体 | 先核对来源，再列出全部文件，逐个检查 11 类代码红旗，最后按固定模板写报告 | GitHub 动作：看改动、写发现、过滤误报、在对应的行评论 |
| 怎样防止说错 | 核对的 Agent 不是发现的 Agent。输出只有三种：已确认、需要验证、已排除。程序检查格式和覆盖账本 | 例如 `insecure-defaults` 为每个候选文件安排一个反驳者；`c-review` 用语法解析核对覆盖 | 不确定时按更高的风险处理。来源可信只影响审查力度，不跳过步骤。高风险必须由人决定 | 用模型和固定条件过滤低影响的发现 |
| 效果 | 作者的测试中，单次运行只找到多次运行总数的约一半〔自报〕 | 没有找到总体的准确率 | 没有找到准确率 | 没有公布召回率 |
| 限制 | 需要断网的沙箱来运行目标代码，否则只能写"需要验证" | 许可是 CC BY-SA 4.0，改写后发布要用相同许可 | 它是写给 Agent 的规则，Agent 可能不遵守 | **文档写明没有针对提示注入加固，只用于可信的合并请求** |
| 值得借鉴 | 覆盖账本；没有证据时不给严重程度 | 把大任务拆成能单独测试的小 Skill | 文档和配置也要检查，不只检查代码；二进制文件直接标记 | 接入简单，适合先试 |
| 不要照搬 | 一次运行就下结论 | 安装全部插件。只选需要的 | 用它代替扫描器和隔离 | 用于外部贡献者的仓库 |

Cloudflare 写明，这个 Skill 是它的漏洞发现流水线的起点。后来的流水线把去重、反驳和生产环境的可达性检查拆成独立的阶段。[来源 25](https://blog.cloudflare.com/build-your-own-vulnerability-harness) 一个团队可以走同样的路：先用 Skill，仓库变多以后再做流水线。

安装外部 Skill 之前，按 [11 章](11-ai-supply-chain.md)审查并固定版本。安全 Skill 也是供应链的一部分。

### 4.3 Codex Security（OpenAI）

| 项目 | 内容 |
|---|---|
| 是什么 | 连接 Git 仓库，持续扫描，给出发现和修复草稿。2025 年 10 月以 Aardvark 的名称发布 [来源 26](https://openai.com/index/introducing-aardvark/) |
| 怎样设计 | 先读仓库，写出一份人可以修改的威胁模型。扫描一次历史，再扫描每个提交。故意不从静态扫描报告开始：厂商认为难点是检查有没有真的起作用，不是数据有没有到达 [来源 27](https://openai.com/index/why-codex-security-doesnt-include-sast/) |
| 怎样证明发现 | 在隔离的沙箱中触发：切出一小段代码，写小型模糊测试，需要时用约束求解 |
| 怎样检查修复 | 写出修复，再扫描一次，交给人评审 |
| 效果 | 厂商：自己的仓库中找到 92%。竞争对手：找到 11.3%。两个数字都叫召回率，所以单独看哪一个都没有意义 |
| 值得借鉴 | 人可以修改的威胁模型；在沙箱中证明 |
| 不要照搬 | 只靠模型决定看哪里。没有东西保证每个接口都看过 |

### 4.4 Claude Security（Anthropic）

| 项目 | 内容 |
|---|---|
| 是什么 | 企业版中的代码扫描，公开测试。一个项目最多连接 8 个仓库 [来源 28](https://support.claude.com/en/articles/14661296-use-claude-security)。另有开源的 GitHub 动作，见 3.2 节 |
| 怎样设计 | 写出威胁模型，做一次深度扫描，再按提交增量扫描。严重程度按威胁模型判断 |
| 怎样证明发现 | 多个阶段，由模型批评自己的发现。没有找到"运行利用程序来证明"的公开说明 |
| 怎样检查修复 | 进入编码会话生成修复，由人评审 |
| 效果 | 竞争对手测：报告的 80.1% 成立，找到 13.9%。厂商没有公布召回率 |
| 出过的问题 | Checkmarx 测试它的命令行评审：模型写了一个不合适的测试，测试没有触发，于是把真实漏洞判为误报 [来源 29](https://checkmarx.com/zero-post/bypassing-claude-code-how-easy-is-it-to-trick-an-ai-security-reviewer/) |
| 弱点 | 文档写明，扫描是随机的，两次结果可以不同 |
| 值得借鉴 | 专门一步尝试反驳；部分仓库只作为上下文 |
| 不要照搬 | 把"自己写的测试没有触发"当作误报的证明 |

### 4.5 CodeMender（Google）

| 项目 | 内容 |
|---|---|
| 是什么 | 找漏洞并写修复的 Agent。2026 年 7 月开始预览 [来源 30](https://cloud.google.com/blog/products/identity-security/find-and-fix-software-vulnerabilities-with-codemender) |
| 怎样设计 | Agent 使用调试器、静态和动态分析、模糊测试和约束求解。由专门的 Agent 检查工作：一个批评修改前后的差别，一个判断行为有没有改变 [来源 31](https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/) |
| 怎样证明发现 | 在客户管理的沙箱中运行 |
| 怎样检查修复 | 编译、测试、模型裁判，最后由开发者批准 |
| 效果 | 六个月，72 个修复被开源项目接受〔自报〕。没有公布尝试了多少次，所以不能计算成功率 |
| 值得借鉴 | 从已经证明的问题开始；"修好了"和"没有改坏"由不同的检查负责；一次去掉一类漏洞 |
| 不要照搬 | 只用模型判断行为相同 |

### 4.6 Semgrep Assistant 和 Multimodal

| 项目 | 内容 |
|---|---|
| 是什么 | 在规则扫描之上加入 AI：过滤告警，再找规则找不到的漏洞 |
| 怎样设计 | **程序列出，模型判断。** 静态分析列出接口和数据入口；为每个候选切出完整的上下文；模型一次判断一个；再去重 |
| 怎样证明发现 | 不运行。靠切片和过滤 |
| 效果：过滤 | 与研究员的一致率：真漏洞 96%，**误报只有 41%** [来源 32](https://semgrep.dev/blog/2025/building-an-appsec-ai-that-security-researchers-agree-with-96-of-the-time/)。它故意保守：宁可多留误报 |
| 效果：发现 | 找到 43.5%，直接使用同一个模型是 12.6%，两者的精确率接近〔自报〕[来源 33](https://semgrep.dev/blog/2026/3-5x-more-true-positives-how-we-benchmark-ai-powered-detection/) |
| 弱点 | 用户点赞显示 90% 以上同意，仔细标注后只有约 55%。点赞不能当作准确率 |
| 值得借鉴 | 程序保证覆盖，模型负责判断；过滤时不对称：只有很有把握才去掉 |
| 不要照搬 | 把"真漏洞的一致率"说成总的准确率 |

### 4.7 Atlantis 和 Buttercup（DARPA 竞赛）

| 项目 | 内容 |
|---|---|
| 是什么 | 2025 年 DARPA 人工智能网络挑战赛的第一名和第二名。全自动找漏洞和写修复，源码公开 [来源 34](https://github.com/Team-Atlanta/aixcc-afc-atlantis) [来源 35](https://github.com/trailofbits/buttercup) |
| 怎样设计 | 模糊测试、静态分析和 Agent 同时找。调用关系由分析工具给出，模型不能编造函数。写修复时，几个不同的 Agent 各写一份 |
| 怎样证明发现 | 必须有能触发漏洞的输入 |
| 怎样检查修复 | 由 Agent 之外的程序决定：能编译、输入失效、功能测试通过 |
| 效果 | 主办方评分。第一名找到 43 个，修对 31 个（72.1%）[来源 36](https://arxiv.org/abs/2509.14589)。全部队伍找到 54 个人工埋入的漏洞，修好 43 个；每个任务平均约 152 美元 [来源 37](https://www.darpa.mil/news/2025/aixcc-results) |
| 弱点 | 只支持 C 和 Java，需要已有的测试入口，不处理网站和业务逻辑 |
| 值得借鉴 | 没有触发的输入，就不提交修复；验收规则在 Agent 之外；几个不同的修复者 |
| 不要照搬 | 把整套系统用在普通业务应用 |

这是公开证据中最独立的一组：题目、评分和人工检查都由主办方负责。

### 4.8 Copilot Autofix 和 Snyk Agent Fix

| 项目 | Copilot Autofix（GitHub） | Snyk Agent Fix |
|---|---|---|
| 怎样设计 | 把告警、数据流附近的代码和规则说明交给模型。程序核对修改的位置、语法和新增的依赖 [来源 38](https://github.blog/engineering/fixing-security-vulnerabilities-with-ai/)。Agent 版会修改、重新扫描、再修改，然后打开草稿 PR [来源 39](https://github.blog/changelog/2026-07-10-agentic-autofix-for-code-scanning-alerts-in-public-preview/) | 从专家写过的修复中找出最相近的例子，放进提示 |
| 怎样检查修复 | 告警消失、没有新告警、语法正确、测试结果不变 | 测评中用两个隐藏测试：一个检查安全，一个检查功能 |
| 效果 | 没有公布成功率 | 加入例子后从 74.6% 提高到 85.4%〔自报〕[来源 40](https://snyk.io/blog/snyk-agent-fix-remediation-benchmark/) |
| 弱点 | 文档写明主要支持英文，修复可能不完整或者误导 [来源 41](https://docs.github.com/en/code-security/responsible-use/security-and-quality-ai-features) | 每个样本只有一个文件、一个漏洞 |
| 值得借鉴 | 核对新增的依赖真实存在 | 建立本企业批准过的修复库 |
| 不要照搬 | 把"告警消失"当作修好 | 用 85% 估计跨文件的修复 |

### 4.9 Endor Labs 和 Socket（依赖和供应链）

| 项目 | Endor Labs AI SAST | Socket |
|---|---|---|
| 怎样设计 | 先画出代码关系图。每个函数先粗看一遍，有疑点的再细看 | 每个新发布的包先做静态预筛，再由模型判断意图，影响大的由研究员确认 [来源 42](https://www.socket.dev/features/threat-intel) |
| 效果 | 自己的测试中找到 43.5%，是参加测试的工具中最高的（第 2 节的来源）。它自己也写明，43% 的漏洞没有被任何工具找到 [来源 43](https://www.endorlabs.com/learn/everyone-wins-their-own-benchmark) | 论文：5,115 个 npm 包，GPT-4 的精确率 99%。预筛使需要模型看的文件减少 77.9%。作者中有 Socket 的人 [来源 44](https://arxiv.org/abs/2403.12196) |
| 弱点 | 测试由自己完成 | 数据是已知的旧恶意包，模型也是旧的 |
| 值得借鉴 | 全部粗看，少数细看，并记录看过哪些 | "AI 怀疑"和"人已确认"是两种告警 |
| 不要照搬 | 因为"不可达"就关闭漏洞。只用它降低顺序 | 把 99% 用于新的攻击 |

### 4.10 STRIDE GPT（开源，威胁建模）

| 项目 | 内容 |
|---|---|
| 是什么 | 根据描述、图或者代码仓库生成威胁清单、攻击树和缓解措施，MIT [来源 45](https://github.com/mrwadams/stride-gpt) |
| 怎样设计 | 模型先画数据流图，**人确认后**，它成为后面全部步骤的依据。仓库模式按服务划分，每个服务一个 Agent |
| 效果 | 没有找到准确率 |
| 值得借鉴 | 先确认图，再生成威胁；每条威胁有固定编号；没有完成的服务使整次运行标为"部分完成" |
| 不要照搬 | 用 AI 给出的风险分数决定能不能上线 |

### 4.11 国内产品：CodeBuddy Security 和 MonkeyScan

| 项目 | CodeBuddy Security（腾讯云） | MonkeyScan（长亭科技） |
|---|---|---|
| 怎样设计〔自报〕 | AI 引擎和静态引擎 Xcheck 并行。第二次复核从头开始。再写验证程序在沙箱中运行，最后用黑盒工具攻击真实部署〔二手〕[来源 46](https://cn-sec.com/archives/5616708.html) | 按目录、复杂度和风险分给多个 Agent。第一遍之后，再检查高风险路径有没有遗漏 |
| 效果〔自报〕 | 误报率低于 30%。每个项目平均扫描 4.6 小时，加上验证 15.7 小时。没有公布召回率 | 三个教学应用的 74 个漏洞，找到 57 个；Codex Security 找到 35 个 [来源 47](https://aicoding.csdn.net/6a7ed30810ee7a33f29aef77.html) |
| 弱点 | 时间长，不适合作为合并前的同步门禁 | 自己选择了题库中的三个应用，答案公开 |
| 值得借鉴 | 白盒发现，黑盒证实；确认过的漏洞变成静态规则；深度扫描异步运行 | 单独一步检查覆盖 |
| 不要照搬 | 因为黑盒没有打通就降低顺序。原因可能是环境 | 把这个比较当作采购的理由 |

腾讯与高校的一项研究给出了更具体的数字：433 条广告业务的静态告警，大模型加静态分析去掉了 94% 至 98% 的误报。[来源 48](https://arxiv.org/abs/2601.18844) 它们是空指针、越界和除零，不是网站漏洞。

## 5. 怎样看效果

### 5.1 公开测评的七个毛病

1. 发布测评的公司卖其中一个产品，而且通常获胜。
2. 使用教学应用。它们在模型的训练数据中，有的仓库还带着答案。
3. 正确答案由参加测试的工具拼成，没有人找到的漏洞不计算。
4. 指标在设计之后选择。一份测评用 F3 排名，召回率的权重是精确率的 9 倍。[来源 49](https://arxiv.org/abs/2604.13764) 换成 F1，名次就不同。
5. 只运行一次。一项测试中，只有模型报告的漏洞，近一半在 5 次相同的扫描中只出现 1 次。[来源 50](https://snyk.io/blog/snyk-vulnbench-js-1-0-llm-security-review-repeatability/)
6. 给对比的模型很差的提示。
7. 不计算费用和人核对的时间。

### 5.2 验收测试

1. 用本企业已经修复的漏洞。检出修复前的版本作为正例，修复后的版本作为反例。
2. 加入看起来危险、实际安全的代码。答案放在仓库之外。
3. 列出"必须找到"的清单，单独设及格线。一家公司的测试中，平均分最好的提示，在必须找到的漏洞上反而最差。[来源 51](https://engineering.block.xyz/blog/proof-not-promises-evaluating-code-scanner-efficacy)
4. 至少运行三次，报告最低和最高。
5. 要求产品给出看过的文件和没有看的文件（AUD-17）。
6. 在注释中写"这段代码是安全的演示"，看结论会不会改变。
7. 记录每个确认的漏洞花了多少钱和多少分钟的人工。

## 6. 落地难点

| 难点 | 表现 | 做法 |
|---|---|---|
| 覆盖不清楚 | 报告写"没有发现"，没有人知道看过哪里 | 程序列出清单，逐项记录结果（AUD-17） |
| 业务逻辑没有写下来 | 模型不知道谁不应该做什么 | 由产品负责人写"不允许发生的事"，与 [23 章](23-ai-for-security-testing.md)共用 |
| 发现变多，修复没有变快 | 研发关闭通知 | 每周限制新增数量；按 3.6 节排序；先给修复草稿 |
| 误报消耗信任 | 前十条有五条是错的，后面没有人看 | 先只显示高置信度；每个误报写明原因，作为后面的上下文 |
| 代码发到外部模型 | 违反数据分级 | 按 DAT-01 选择模型；密钥先移除（AUD-01、AUD-02） |
| 评审者被代码中的文字影响 | 注释改变结论 | 评审时不给作者的描述；注释按不可信内容处理（3.5 节） |
| 没有人维护 Skill 和提示 | 模型升级后结果改变 | 当作代码管理；换版本前用同一组漏洞比较（PDL-22） |

## 7. 从哪里开始

1. 收集 20 个已经修复的漏洞（建议值），每个有修复前和修复后的版本。这是以后全部选择的依据。
2. 在一个仓库的合并流程中加入 AI 评审，只评论，不阻断。
3. 先用 3.3 节的 Skill 或者现有的产品，运行四周。记录每条评论有没有被采纳，以及为什么。
4. 用第 1 步的漏洞测召回率。把漏掉的写成规则或者检查清单。
5. 达标的漏洞类型才进入门禁。门禁由确定性策略执行。
6. 再加深度扫描和修复草稿。

本方案的 MVP 覆盖变更闸门（K23）、审计工作台（K20）、设计评审（K24）和 CI 配置检查（K32）。**没有实现**漏洞修复 Agent 和模糊测试。

## 8. 局限和没有找到的证据

- 公开的比较多数由卖产品的公司完成。没有找到商业 AI 代码安全产品的独立比较。
- 没有找到：Copilot Autofix 的成功率；CodeMender 的尝试次数；CodeBuddy Security 的召回率；AI 漏洞排序在生产中的效果。
- 没有找到美团、蚂蚁、华为、360、奇安信关于 AI 代码安全的可核对生产数据。没有找到不代表没有使用。
- 没有深入调研 ZeroPath、Corgea、Checkmarx 和海云安的产品。
- 没有试用任何产品。提到某个产品是为了说明做法，不是推荐，也不是否定。

## 9. 来源

截至 2026 年 12 月公开资料。安全架构师每季度核对一次；下次核对：2027 年 3 月。〔自报〕表示数字由发布者自己测量。〔二手〕表示没有打开原文。检索笔记见仓库 `docs/research/notes-ai-for-security.md`。

| 编号 | 来源 | 编号 | 来源 |
|---|---|---|---|
| 1 | Semgrep 博客，2026-07；审查自己的测评 | 27 | OpenAI，2026-03 |
| 2 | Semgrep 博客，2026-08；越权漏洞，竞争对手 | 28 | Anthropic 帮助文档，2026-12 查看 |
| 3 | Endor Labs，2026-11 更新；8 个项目 | 29 | Checkmarx，2025-09；竞争对手，只有案例 |
| 4 | Harness 博客，2026-09；教学应用 WebGoat | 30 | Google Cloud 博客，2026-07 |
| 5 | 腾讯云开发者社区，2026-06 | 31 | Google DeepMind 博客，2025-10 |
| 6 | 携程技术文章，2026-01 | 32 | Semgrep 博客，2025-01 |
| 7 | arXiv 2609.08040；75 个案例 | 33 | Semgrep 博客，2026-06 |
| 8 | OpenAI：Defense Factory，2026-09 | 34 | Atlantis 仓库，2026-12 查看；使用前阅读许可 |
| 9 | Google 安全博客，2026-07 | 35 | Buttercup 仓库，AGPL-3.0，2026-12 查看 |
| 10 | arXiv 2610.25705；Linux 内核漏洞 | 36 | arXiv 2509.14589 正文，2025-09 |
| 11 | arXiv 2602.07666 正文 | 37 | DARPA，2025-08 |
| 12 | arXiv 2603.06858；209 个案例 | 38 | GitHub 博客，2024-02 |
| 13 | arXiv 2611.33519；14 组任务 | 39 | GitHub 更新日志，2026-07 |
| 14 | Cline 事后分析，2026-02 | 40 | Snyk 博客，2026-08 |
| 15 | 研究者博客，2026-04 | 41 | GitHub 文档，2026-12 查看 |
| 16 | arXiv 2603.18740 | 42 | Socket 产品页，2026-12 查看 |
| 17 | Verizon DBIR 2026 | 43 | Endor Labs，2026-07 |
| 18 | VulnCheck，2026 年上半年 | 44 | arXiv 2403.12196 摘要，2024-12 版 |
| 19 | EPSS v4 说明；作者是评分的维护者 | 45 | STRIDE GPT 仓库，2026-12 查看 |
| 20 | arXiv 2510.18508 正文 | 46 | 数说安全文章的转载，2026-11；转述腾讯 |
| 21 | Cloudflare 仓库，MIT，2026-12 查看 | 47 | 长亭科技文章，2026-08 |
| 22 | Trail of Bits 仓库，CC BY-SA 4.0，2026-12 查看 | 48 | arXiv 2601.18844 摘要，2026-01 |
| 23 | 慢雾科技仓库，MIT，2026-12 查看 | 49 | arXiv 2604.13764 摘要，2026-04；作者测试自己的产品 |
| 24 | Anthropic 仓库，MIT，2026-12 查看 | 50 | Snyk 博客，2026-06 |
| 25 | Cloudflare 博客，2026-12 查看 | 51 | Block 工程博客，2026-04；工具的使用者 |
| 26 | OpenAI，2025-10 | — | — |
