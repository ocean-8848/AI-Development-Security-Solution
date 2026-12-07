# AI Development Security Solution

> AI 开发安全解决方案 —— 思考与沉淀

本仓库用于记录和沉淀 AI 开发过程中的安全问题、解决方案与实践思考。

## AI研发安全方案与产品

正式方案位于 [`handbook/`](handbook/README.md)：

- 正文：[handbook/README.md](handbook/README.md)（安全方案 01–21 章，安全产品 P00–P10，3 份模板）
- 产品总览：[handbook/products/P00-overview.md](handbook/products/P00-overview.md)
- 产品代码：[tools/](tools/README.md)（全部 32 个组件的 MVP，命令为 `adss`）
- 调研报告：[docs/research/](docs/research/README.md)
- 目标与验收标准：[docs/GOAL.md](docs/GOAL.md)
- 交互工具：[handbook/interactive/](handbook/interactive/)
- 编写规范：[handbook/docs/WRITING-GUIDE.md](handbook/docs/WRITING-GUIDE.md)

构建单页版（输出到 `handbook/dist/index.html`）：

```bash
cd handbook/tools && npm i && node build.mjs
```

检查编号、统计、组件和链接是否一致：

```bash
node handbook/tools/check.mjs
```
