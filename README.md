# AI Development Security Solution

> AI 开发安全解决方案 —— 思考与沉淀

本仓库用于记录和沉淀 AI 开发过程中的安全问题、解决方案与实践思考。

## ADSS 企业 AI 安全方案

正式方案位于 [`handbook/`](handbook/README.md)：

- 正文：[handbook/README.md](handbook/README.md)（01–20 章 + 3 份模板）
- 工具 MVP：[tools/](tools/README.md)（组件准入扫描器、MCP 策略网关、护栏）
- 交互工具：[handbook/interactive/](handbook/interactive/)
- 编写规范：[handbook/docs/WRITING-GUIDE.md](handbook/docs/WRITING-GUIDE.md)

构建单页版（输出到 `handbook/dist/index.html`）：

```bash
cd handbook/tools && npm i && node build.mjs
```
