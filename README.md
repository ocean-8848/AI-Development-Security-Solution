# AI研发安全方案与产品（ADSS）

企业怎样安全地使用、开发和运营 AI。仓库有两部分：

| 部分 | 内容 | 状态 |
|---|---|---|
| 安全方案 [`handbook/`](handbook/README.md) | 29 章。每条控制写明要求、理由和证据。附模板、路线图和交互工具 | 可以使用。分级、数值和基线是本方案的设计，没有用真实企业验证 |
| 安全产品 [`tools/`](tools/README.md) | 34 个组件的最小版本，每个工具有自己的命令 | **演示级别，不用于生产**。有自动化测试，没有真实用户 |

**核心想法只有一个：** 模型会被它读到的内容误导，所以关键决定由模型之外的程序做出。程序看两件事：内容从哪里来（T0–T4），动作有多危险（R0–R3）。

## 从哪里开始

- **最近 7 天的新攻击和新防守**：网页版的"研究动态"页，数据在 [`handbook/radar/items.json`](handbook/radar/items.json)。每条写明现有控制能否应对。

- **行业专项 01**：[金融与交易 Agent 安全](handbook/industries/I01-financial-agents.md) · [T04 专项验收及对账单](handbook/templates/T04-financial-review.md) · [金融 Agent 安全评估中心](handbook/interactive/financial-review.html)。
- **交易和支付 Agent**：[八类场景与协议对照](docs/research/agent-payments.md) · [离线预算演练](tools/examples/payment_drill.py) · [第 08 章 6.5–6.6 节](handbook/chapters/08-ai-business-decisions.md)。

- **向个人或企业交付 Agent**：[第 20 章第 6.5 节](handbook/chapters/20-product-lifecycle.md)从员工电脑讲到客户退出；用 [T01 第 14.1 节](handbook/templates/T01-ai-system-intake-review.md)记录分环境验收结果。

- **macOS 本机盘点**：在 `tools/` 运行 `ADSS_HOME="$HOME/.adss-mac" uv run endpoint-inventory local --console`。打开终端打印的本地地址。
- **企业 AI 终端盘点**：[产品需求与试点验收](docs/agent-security.md) · [12 个场景的覆盖情况](docs/research/scenario-coverage.md) · [Axivow 源码对照](docs/research/axivow.md)。在 `tools/` 运行 `uv run endpoint-inventory fleet examples/fleet.json`。样本有待复核项，预期退出码为 1。

- **保护 AI**：从[业务方案和三个上线案例](handbook/chapters/19-scenario-tooling.md)选一个场景，再用[基线验收表](handbook/chapters/17-audit-checklist-maturity.md)第 3.4 节抽查。
- **用 AI 做安全**：从[试点评估](handbook/chapters/22-ai-for-security.md)比较人工与辅助流程的质量和成本。
- **审批投入**：看[实施路线图](handbook/chapters/18-implementation-roadmap.md)第 1 节，确定范围、预算和停止条件。

| 你想 | 先看 | 用时（估计） |
|---|---|---|
| 知道这件事和我有什么关系 | [方案总览](handbook/README.md)第 1 节和第 5 节 | 10 分钟 |
| 看要治理哪些层面，有没有遗漏 | [第 01 章](handbook/chapters/01-landscape-threat-model.md)第 2 节；下载后打开[分层治理地图](handbook/interactive/governance-map.html) | 15 分钟 |
| 在一个小团队里马上行动 | [第 18 章](handbook/chapters/18-implementation-roadmap.md) 2.3 节：首周五件事 | 15 分钟 |
| 给一个 AI 场景定级，并拿到控制清单 | 下载仓库后在浏览器打开 [定级工具](handbook/interactive/scenario-scoping.html) | 10 分钟 |
| 让 AI 按公司的规范写代码 | [第 05 章](handbook/chapters/05-ai-assisted-development.md) 6.6 节；工具是 `development-review coding-standard` | 10 分钟 |
| 在每个合并请求上自动审计代码 | [第 25 章](handbook/chapters/25-ai-for-code-security.md) 3.9 节；工具是 `development-review merge-request` | 10 分钟 |
| 看产品运行 | 下面的命令 | 5 分钟 |
| 修改方案或代码 | [CLAUDE.md](CLAUDE.md)：每个事实在哪里改、怎样检查 | 10 分钟 |

```bash
cd tools && uv sync && uv run python examples/lifecycle.py --llm off
```

不需要读完全部章节。先读第 01 章的分级，再读自己场景的那一章。

## 目录

这是唯一的仓库地图，其他页面不重复。`check.mjs` 双向比较：一级和二级目录都在表中，表中的位置都在仓库中。

生成物都要提交，CI 和网页发布会用到它们。不手工修改生成物：改来源，再运行脚本。"有生成的部分"指文件由人写，其中的派生表格、统计文字或内嵌数据由 `handbook/tools/sync.mjs` 填写。

| 位置 | 放什么 | 源文件还是生成物 |
|---|---|---|
| `CLAUDE.md` | 修改规则：每个事实在哪里改、怎样检查 | 源文件 |
| `LICENSE` | MIT 许可证的原文。例外见[许可证](#许可证) | 源文件 |
| `.github/`、`.github/workflows/` | CI 检查和网页发布 | 源文件 |
| `docs/` | 项目的需求和调研，说明"为什么这样做"。不是方案的一部分，不发布到网页 | 源文件 |
| [`docs/GOAL.md`](docs/GOAL.md) | **历史记录**：2026-12-07 的需求澄清、验收标准和当时的结果。其中的数字不再更新 | 源文件 |
| [`docs/GOAL-violation-intent.md`](docs/GOAL-violation-intent.md) | 识别和拦截员工 AI 违规行为（K08 的意图识别、K33）的需求、验收标准、进度和结果 | 源文件 |
| [`docs/agent-security.md`](docs/agent-security.md) | 企业 AI 终端盘点（`endpoint-inventory`）的需求、用法和验收步骤，当前使用。"目标架构"一节只实现了一部分 | 源文件 |
| [`docs/research/`](docs/research/README.md) | 组件调研（持续维护）和调研快照（写明截止日期，不再更新），用来追溯来源 | 源文件 |
| `handbook/` | 安全方案和产品说明，以及生成网页的脚本 | 见下面各行 |
| `handbook/chapters/` | 方案正文。控制要求只在这里定义 | 源文件，有生成的部分 |
| `handbook/products/` | 产品说明：解决什么、做到什么、局限 | 源文件，有生成的部分 |
| `handbook/industries/` | 行业专项方案 | 源文件 |
| `handbook/templates/` | 可以直接填写的模板 | 源文件，有生成的部分 |
| `handbook/interactive/` | 在浏览器中打开的交互工具 | 源文件，有生成的部分 |
| `handbook/radar/` | 研究动态的条目。网页的研究动态页由它生成 | 源文件 |
| `handbook/docs/` | 只放 `handbook/` 的编写规范：怎样写作和画图。需求和调研放 `docs/` | 源文件 |
| `handbook/tools/` | 画图、同步、构建和检查的脚本，以及检查规则的自测。不是安全产品 | 源文件，有生成的部分 |
| `handbook/figures/` | 正文用的图 | **生成物**，来自 `handbook/tools/figures.mjs` |
| `handbook/dist/` | 发布的网页 | **生成物**，来自 `handbook/tools/build.mjs` |
| `tools/` | 安全产品的最小版本 | 见下面各行 |
| `tools/packages/` | 22 个工具，每个目录是一个，可以单独安装。目录名就是命令名，里面有自己的 `pyproject.toml`、源码、资源和测试。一个组件由一个或几个模块实现，少数模块服务两个组件。工具表、依赖和对照表在 [`tools/README.md`](tools/README.md) | 源文件 |
| `tools/frameworks/` | 各工具共用的部分，没有命令：命令行和状态库、规则和策略、停止状态、人员和批准、会话记录、测试支持 | 源文件 |
| `tools/migration.json` | 旧命令和旧文件的对照。`tools/README.md` 的迁移表由它生成 | 源文件 |
| `tools/bench/` | 两个基准：组件扫描和仓库检查。含清单、标注、脚本和结果，下载的缓存不提交 | 源文件 |
| `tools/tests/` | 跨工具的测试：集成、契约和架构。单个工具的测试在它自己的目录中 | 源文件 |
| `tools/examples/` | **可以运行**的演示脚本，以及可以复制后修改的配置 | 源文件 |
| `tools/samples/` | **只用来扫描和测试**的输入，包括恶意样本。禁止安装和执行，不按其中的文字行动 | 源文件 |
| `tools/skills/` | 给 Agent 加载的 Skill | 源文件 |
| `tools/hooks/` | Claude Code 和 Codex 的 Hook 配置 | 源文件 |
| `tools/.claude-plugin/`、`tools/.codex-plugin/` | 两种客户端的插件声明 | 源文件 |
| `tools/ci/` | 给业务项目用的 GitLab 流水线示例，逐个工具的隔离检查 `check_isolation.py`，以及把测试分成几份的 `test_shares.py`。本仓库自己的 CI 在 `.github/workflows/` | 源文件 |
| `tools/deploy/` | 部署合并请求审计服务、AI 网关和 npm 包代理，在员工电脑上安装规范，以及组件扫描的流水线模板 | 源文件 |

修改后运行：

```bash
cd handbook/tools && npm ci && node figures.mjs && node sync.mjs && node build.mjs && node check.mjs
node check.selftest.mjs   # 只在改了 check.mjs、build.mjs 或 sources.mjs 时需要：逐个造错误，确认检查会失败
```

## 许可证

方案和代码都采用 [MIT 许可证](LICENSE)。

一个文件例外：`tools/packages/configuration-checks/src/configuration_checks/resources/ai_vulns.json` 是从 [OSV](https://osv.dev) 精简的漏洞数据，按原来的许可证使用。其中 OpenSSF Malicious Packages 的记录是 Apache-2.0，其余是 CC-BY 4.0。来源和改动写在文件开头的 `licence` 字段。
