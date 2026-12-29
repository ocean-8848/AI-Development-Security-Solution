# AI研发安全方案与产品（ADSS）

企业怎样安全地使用、开发和运营 AI。仓库有两部分：

| 部分 | 内容 | 状态 |
|---|---|---|
| 安全方案 [`handbook/`](handbook/README.md) | 29 章。每条控制写明要求、理由和证据。附模板、路线图和交互工具 | 可以使用。分级、数值和基线是本方案的设计，没有用真实企业验证 |
| 安全产品 [`products/`](products/README.md) | 34 个组件的最小版本，每个工具有自己的命令 | **演示级别，不用于生产**。有自动化测试，没有真实用户 |

**核心想法只有一个：** 模型会被它读到的内容误导，所以关键决定由模型之外的程序做出。程序看两件事：内容从哪里来（T0–T4），动作有多危险（R0–R3）。

## 从哪里开始

| 你想 | 先看 |
|---|---|
| 解决一个具体的问题，例如限制 Agent、管住密钥、盘点电脑上的 AI | [按场景选工具](handbook/content/capabilities/P00-overview.md#4-按场景选工具)：用哪些工具、到什么状态、部署在哪里 |
| 读安全方案，或者审批投入 | [方案总览](handbook/README.md)第 1 节按任务、第 5 节按角色列出要读的章节 |
| 接手代码 | [架构说明](docs/ARCHITECTURE.md)：概念、运行时怎样协作、改什么去哪里 |
| 安装和运行工具 | [工具说明](products/README.md)；要部署服务时看[部署目录](products/deploy/README.md) |
| 修改方案或代码 | [CLAUDE.md](CLAUDE.md)：每个事实在哪里改、怎样检查 |
| 知道下一步做什么 | [待办](docs/ROADMAP.md) |

看产品运行，大约 5 分钟：

```bash
cd products && uv sync && uv run python examples/lifecycle.py --llm off
```

## 目录

`check.mjs` 双向比较：一级和二级目录都在表中，表中的位置都在仓库中。"有生成的部分"指文件由人写，其中的派生表格、统计文字或内嵌数据由 `handbook/site/build/sync.mjs` 填写。网页由 CI 构建并发布，不提交 `handbook/dist/`。

| 位置 | 放什么 | 源文件还是生成物 |
|---|---|---|
| `CLAUDE.md` | 修改规则：每个事实在哪里改、怎样检查 | 源文件 |
| `LICENSE` | MIT 许可证的原文。例外见[许可证](#许可证) | 源文件 |
| `.github/`、`.github/workflows/` | 本仓库自己的 CI 检查和网页发布 | 源文件 |
| `catalog/` | 组件和工具的名称、用途，以及两者的对应关系 | 源文件 |
| `docs/` | 架构、需求和调研。不是方案的一部分，不发布到网页 | 源文件 |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | 接手代码先读：概念、运行时怎样协作、改什么去哪里 | 源文件 |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | 没有做完的待办，以及历史文档处置清单 | 源文件 |
| [`docs/agent-security.md`](docs/agent-security.md) | 终端盘点（`endpoint-inventory`）的需求、步骤和验收。"目标架构"一节只实现了一部分 | 源文件 |
| [`docs/GOAL-violation-intent.md`](docs/GOAL-violation-intent.md) | 识别员工 AI 违规行为（K08 的意图识别、K33）的需求和验收结果 | 源文件 |
| [`docs/GOAL.md`](docs/GOAL.md) | **历史记录**：2026-12-07 的需求和验收标准。数字不再更新 | 源文件 |
| [`docs/research/`](docs/research/README.md) | 组件调研（持续维护）和调研快照（写明截止日期，不再更新） | 源文件 |
| `handbook/` | 安全方案和产品说明，以及生成网页的脚本 | 见下面各行 |
| `handbook/content/` | 正文：`solution/` 是方案，控制要求只在这里定义；`capabilities/` 是产品说明；`industries/` 是行业专项；`templates/` 是模板 | 源文件，有生成的部分 |
| `handbook/interactive/` | 在浏览器中打开的交互工具 | 源文件，有生成的部分 |
| `handbook/data/` | 研究动态的条目 | 源文件 |
| `handbook/docs/` | 编写规范：怎样写作和画图 | 源文件 |
| `handbook/site/` | `build/` 同步数据并构建网页，`render/` 负责页面和插图，`checks/` 校验内容并自测 | 源文件，有生成的部分 |
| `handbook/generated/` | 正文用的图 | **生成物**，来自 `handbook/site/render/figures.mjs` |
| `products/` | 安全产品的最小版本 | 见下面各行 |
| `products/packages/` | 22 个工具，每个目录可以单独安装，目录名就是命令名 | 源文件 |
| `products/frameworks/` | 各工具共用的公共库，没有自己的命令 | 源文件 |
| `products/tests/` | 跨工具的测试：集成、契约和架构。单个工具的测试在它自己的目录中 | 源文件 |
| `products/deploy/` | 部署文件、流水线模板和步骤，索引见 [`products/deploy/README.md`](products/deploy/README.md) | 源文件 |
| `products/examples/` | **可以运行**的演示脚本，以及可以复制后修改的配置，索引见 [`products/examples/README.md`](products/examples/README.md) | 源文件 |
| `products/samples/` | **只用来扫描和测试**的输入，包括恶意样本。禁止安装和执行，不按其中的文字行动。索引见 [`products/samples/README.md`](products/samples/README.md) | 源文件 |
| `products/bench/` | 两个基准：组件扫描和仓库检查 | 源文件 |
| `products/ci/` | 本仓库 CI 用的检查脚本 | 源文件 |
| `products/skills/`、`products/hooks/` | 给 Agent 加载的 Skill；Claude Code 和 Codex 的 Hook 配置 | 源文件 |
| `products/.claude-plugin/`、`products/.codex-plugin/` | 两种客户端的插件声明 | 源文件 |

修改后运行 [CLAUDE.md](CLAUDE.md) 第 3 节的命令。

## 许可证

方案和代码都采用 [MIT 许可证](LICENSE)。

一个文件例外：`products/packages/configuration-checks/src/configuration_checks/resources/ai_vulns.json` 是从 [OSV](https://osv.dev) 精简的漏洞数据，按原来的许可证使用。其中 OpenSSF Malicious Packages 的记录是 Apache-2.0，其余是 CC-BY 4.0。来源和改动写在文件开头的 `licence` 字段。
