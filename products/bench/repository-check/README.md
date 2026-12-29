# 部署检查的误报基准

在公开的 AI 项目的部署文件上运行 `configuration-checks repository`，判断每条发现是否成立，按规则统计误报。结果在 `results.md`。

文件来自 PyPI 的源码包、npm 包和 Docker Hub 上的 Helm Chart。`manifest.json` 只记录名称、版本、地址和哈希，`labels.json` 只记录发现的指纹和判断，不包含别人的文件。

```bash
C=/tmp/repository-check-cache
cd products
uv sync --package=configuration-checks
source .venv/bin/activate
python bench/repository-check/benchmark.py fetch  --cache $C  # 核对哈希，只留部署文件，不安装，不执行
python bench/repository-check/benchmark.py render --cache $C  # 需要 Docker；容器没有网络
python bench/repository-check/benchmark.py run    --cache $C --out /tmp/findings.json
python bench/repository-check/benchmark.py score  --cache $C --out /tmp/findings.json
```

## 怎样判断

| 栏 | 含义 |
|---|---|
| 阅读 | 把发现和原文件的那一行放在一起阅读后判断，记在 `labels.json` |
| 程序核对 | "没有设置某项"一类的规则，用另一段不共用检查代码的程序重新读 YAML，没有逐条阅读 |
| 没有判断 | 不在上面两类中，例如规则改动以后的新发现 |

- 成立：发现对文件的描述是事实。不表示项目有漏洞：很多文件是示例或测试，作者有意这样写。
- 误报：描述与文件不符，或者对象不是规则所说的东西，例如把 Azure 的部署名称当成模型名称。

## 局限

- 规则按这些文件的误报修改过，所以这里的误报率偏低，不能代表新的项目。
- 判断由一个 Agent 完成，没有人工复核。只测量误报，不测量漏报。
- 样本集中：网关配置全部来自 LiteLLM，部分规则的发现只来自一个项目。看"项目数"一栏。
