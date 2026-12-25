# AI研发安全方案与产品（ADSS）

企业怎样安全地使用、开发和运营 AI。仓库有两部分：

| 部分 | 内容 | 状态 |
|---|---|---|
| 安全方案 [`handbook/`](handbook/README.md) | 29 章。每条控制写明要求、理由和证据。附模板、路线图和交互工具 | 可以使用。分级、数值和基线是本方案的设计，没有用真实企业验证 |
| 安全产品 [`tools/`](tools/README.md) | 33 个组件的最小版本，共用命令 `adss` | **演示级别，不用于生产**。有自动化测试，没有真实用户 |

**核心想法只有一个：** 模型会被它读到的内容误导，所以关键决定由模型之外的程序做出。程序看两件事：内容从哪里来（T0–T4），动作有多危险（R0–R3）。

## 从哪里开始

- **最近 7 天的新攻击和新防守**：网页版的"研究动态"页，数据在 [`handbook/radar/items.json`](handbook/radar/items.json)。每条写明现有控制能否应对。

- **行业专项 01**：[金融与交易 Agent 安全](handbook/industries/I01-financial-agents.md) · [T04 专项验收及对账单](handbook/templates/T04-financial-review.md) · [金融 Agent 安全评估中心](handbook/interactive/financial-review.html)。
- **交易和支付 Agent**：[八类场景与协议对照](docs/research/agent-payments.md) · [离线预算演练](tools/examples/payment_drill.py) · [第 08 章 6.5–6.6 节](handbook/chapters/08-ai-business-decisions.md)。

- **向个人或企业交付 Agent**：[第 20 章第 6.5 节](handbook/chapters/20-product-lifecycle.md)从员工电脑讲到客户退出；用 [T01 第 14.1 节](handbook/templates/T01-ai-system-intake-review.md)记录分环境验收结果。

- **macOS 本机盘点**：在 `tools/` 运行 `ADSS_HOME="$HOME/.adss-mac" uv run adss shadow local --console`。打开终端打印的本地地址。
- **企业 AI 终端盘点**：[产品需求与试点验收](docs/agent-security.md) · [Axivow 源码对照](docs/research/axivow.md)。在 `tools/` 运行 `uv run adss shadow fleet examples/fleet.json`。样本有待复核项，预期退出码为 1。

- **保护 AI**：从[业务方案和三个上线案例](handbook/chapters/19-scenario-tooling.md)选一个场景，再用[基线验收表](handbook/chapters/17-audit-checklist-maturity.md)第 3.4 节抽查。
- **用 AI 做安全**：从[试点评估](handbook/chapters/22-ai-for-security.md)比较人工与辅助流程的质量和成本。
- **审批投入**：看[实施路线图](handbook/chapters/18-implementation-roadmap.md)第 1 节，确定范围、预算和停止条件。

| 你想 | 先看 | 用时（估计） |
|---|---|---|
| 知道这件事和我有什么关系 | [方案总览](handbook/README.md)第 1 节和第 5 节 | 10 分钟 |
| 看要治理哪些层面，有没有遗漏 | [第 01 章](handbook/chapters/01-landscape-threat-model.md)第 2 节；下载后打开[分层治理地图](handbook/interactive/governance-map.html) | 15 分钟 |
| 在一个小团队里马上行动 | [第 18 章](handbook/chapters/18-implementation-roadmap.md) 2.3 节：首周五件事 | 15 分钟 |
| 给一个 AI 场景定级，并拿到控制清单 | 下载仓库后在浏览器打开 [定级工具](handbook/interactive/scenario-scoping.html) | 10 分钟 |
| 让 AI 按公司的规范写代码 | [第 05 章](handbook/chapters/05-ai-assisted-development.md) 6.6 节；工具是 `adss code-standard` | 10 分钟 |
| 在每个合并请求上自动审计代码 | [第 25 章](handbook/chapters/25-ai-for-code-security.md) 3.9 节；工具是 `adss mr-audit` | 10 分钟 |
| 看产品运行 | 下面的命令 | 5 分钟 |
| 修改方案或代码 | [CLAUDE.md](CLAUDE.md)：每个事实在哪里改、怎样检查 | 10 分钟 |

```bash
cd tools && uv sync && uv run python examples/lifecycle.py --llm off
```

不需要读完全部章节。先读第 01 章的分级，再读自己场景的那一章。

## 目录

| 位置 | 内容 |
|---|---|
| `handbook/chapters/` | 方案正文。控制要求只在这里定义 |
| `handbook/products/` | 产品说明：解决什么、做到什么、局限 |
| `handbook/templates/`、`handbook/interactive/` | 模板和交互工具 |
| `handbook/radar/` | 研究动态的条目，网页的研究动态页由它生成 |
| `handbook/dist/` | 程序生成的单页版，不要手工修改 |
| `tools/src/adss/` | 产品代码，一个模块对应一个组件 |
| `docs/research/` | 调研报告和检索笔记。不是方案的一部分，用来追溯来源 |

修改后运行：

```bash
cd handbook/tools && npm ci && node sync.mjs && node build.mjs && node check.mjs
```
