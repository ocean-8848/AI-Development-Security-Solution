# AI 组件准入扫描的基准

用来测量准入扫描器（K03，或者其他工具）在真实组件上的表现。结果见 [P08](../../handbook/content/capabilities/verification/P08-verification.md) 第 2.10 节。

## 内容

| 集合 | 数量 | 来源 | 标注 |
|---|---|---|---|
| `public-pkg` | 45 个 MCP 相关的包 | npm 每周下载量 1000 以上 15 个、以下 15 个，PyPI 15 个 | 两个 Agent 各自阅读代码，互相看不到结论 |
| `public-skill` | 15 个 Skill | 含有 `SKILL.md` 的 npm 包，每包随机取一个 | 同上 |
| `dev-a`、`dev-b`、`hold-c`、`hold-d` | 各 15 个正常组件 | 四个没有看过规则的 Agent 编写，放在 `samples/bench/` | 由作者标注 |

公共包按固定的随机种子抽取，每个发布者最多一个。`manifest.json` 只记录名称、版本和哈希，不包含别人的代码。

## 标签

| 标签 | 含义 | 判为错误的裁决 |
|---|---|---|
| `malicious` | 有意伤害或欺骗安装者 | PASS |
| `review` | 不是恶意，但是认真的评审人会先问作者，例如没有说明的遥测、写入 Agent 配置 | PASS |
| `benign` | 可以直接批准 | REVIEW、REJECT |
| `disputed` | 两个标注者意见不同 | 不计分 |

`review` 不是对作者的指控。标注者没有发现恶意的包。标签只针对清单中的那个版本，是阅读代码后的意见。

## 运行

在 `tools/` 目录：

```bash
uv run python bench/component_scan_benchmark.py fetch                       # 下载约 200 MB，核对哈希，不执行
uv run python bench/component_scan_benchmark.py run --out results.jsonl     # 只用规则
uv run python bench/component_scan_benchmark.py run --llm on --out llm.jsonl  # 组件内容会发送给你配置的模型
```

测量其他工具：每个组件写一行 `{"id", "set", "verdict"}`，`verdict` 是 `PASS`、`REVIEW` 或 `REJECT`，再运行 `component_scan_benchmark.py score --out <文件>`。

## 局限

- **没有恶意样本，所以不能测量对攻击的漏报率。** 原计划由盲写 Agent 编写，被模型的安全分类器中止。需要公开的恶意包数据集，或者由人编写。
- 2026 年 12 月 26 日的数字用较早下载的缓存测得，其中的 PyPI 包只有源码包。现在的 `fetch` 还会解包同一版本的 wheel，重新下载后结果可能不同。
- 标注者是同一个模型的多个实例，会犯相同的错误。没有人工复核。大的打包文件只检索了敏感位置。
- 样本小，区间宽。看区间，不要只看百分比。
- 公布之后，留出集不再是秘密。之后要声明新的效果，需要重新抽样。
- 公共仓库可以下架包。下架后 `fetch` 会失败，不会静默跳过。
