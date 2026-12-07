# P05 基线、部署与配置检查产品

> 适用范围：本章介绍 K13、K30、K31、K32、K26、K27、K29，共 7 个产品。
> 责任角色：基础设施团队（主责）；研发效能、IT 运维、低代码平台负责人（协同）
> 关联章节：[04 员工使用 AI](../chapters/04-employee-ai-assistants.md)、[05 AI 辅助研发](../chapters/05-ai-assisted-development.md)、[21 云端研发、部署与外部 AI](../chapters/21-cloud-deployment-external-ai.md)、[P00 产品总览](P00-overview.md)

## 1. 什么时候使用

这一类产品不在调用路径上。它们读配置、生成策略，或在环境中实测。多数可以直接放进流水线，适合最先试用。

| 如果遇到 | 使用 |
|---|---|
| 开发者各自配置编码 Agent | [K13 研发 Agent 基线管理](#k13)、[K31 Agent 运行环境体检](#k31) |
| 员工用个人账号访问 AI | [K30 AI 账号与浏览器管控](#k30) |
| 使用云 IDE 或 CI 中的 AI Agent | [K32 云端研发环境检查](#k32) |
| 准备部署推理服务、向量库或 Agent | [K26 AI 部署与行为基线检查](#k26) |
| 业务部门用 Dify 或 n8n 搭建流程 | [K27 工作流编排审计](#k27) |
| 使用 LiteLLM、One API 等自建网关 | [K29 AI 网关配置审计](#k29) |

> 🎯 打个比方：这一类产品像房屋验收：对着清单检查电路、门锁和水管。类比的局限：房屋交付后电路不会自己改变，云配置会，所以要定期重新检查。

## 2. 产品怎样协作

```mermaid
flowchart TB
    subgraph A["① 终端和账号 · 员工与开发者"]
        direction TB
        a1["K13 研发 Agent 基线<br/>一份策略，多种客户端"]
        a2["K30 账号与浏览器管控<br/>只用公司账号"]
    end
    subgraph B["② 开发环境 · 代码在哪里写"]
        direction TB
        b1["K32 云端研发环境检查<br/>自动执行配置 · CI Agent"]
        b2["K31 运行环境体检<br/>从内部实测"]
    end
    subgraph C["③ 部署 · 服务在哪里跑"]
        direction TB
        c1["K26 部署与行为基线"]
        c2["K27 工作流编排审计"]
        c3["K29 AI 网关配置审计"]
    end
    A ==>|"合规的客户端和账号"| B
    B ==>|"评审过的仓库和镜像"| C
    style A fill:#ece6f8,stroke:#6b4fbb
    style B fill:#e3ebf9,stroke:#2f66c9
    style C fill:#f8edcc,stroke:#b38300
```

读图要点：

- K13 和 K30 生成策略，其余五个产品做检查。策略要由 MDM、网关和云平台下发。
- 检查类产品的退出码相同：0 通过，1 需要人看，2 停止。流水线可以直接使用。
- 静态检查看文件，K31 看实际环境。两者结果不同时，以 K31 为准。
- 局限：这些产品只认识写进规则的错误。没有发现不等于安全。

## 3. 产品介绍

命令在仓库的 `tools/` 目录运行。尖括号中的内容由使用者替换。每个产品都是演示级别的 MVP，生产使用前先看"局限"。

### <a id="k13"></a>K13 研发 Agent 基线管理

**用一份公司策略生成编码 Agent 的托管配置，并检查漂移。**

每个开发者自己配置 Agent，就会有人打开全自动模式，也会有人允许读取密钥目录。

MVP 能做到：

- 一份 YAML 写明：禁止读取的路径、拒绝和询问的命令、允许的域名、MCP 地址和插件市场。
- 生成 Claude Code 和 Codex 的托管配置文件。
- 只读比对本机配置，列出与基线不同的地方。

```bash
uv run adss baseline compile examples/baseline.yaml --out <输出目录>
uv run adss baseline check examples/baseline.yaml
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 统一下发并锁定 AI 研发工具配置：权限模式、命令拒绝列表、密钥路径拒绝、Hooks、外部仓库受限模式 |
| 支持的控制 | [05](../chapters/05-ai-assisted-development.md)：DEV-02、DEV-06、DEV-08、DEV-09；[21](../chapters/21-cloud-deployment-external-ai.md)：CLD-26、CLD-27、CLD-42 |
| 设计参考 | 厂商托管设置文档 |
| 验证 | 自动化测试；**没有在真实终端下发** |
| 局限 | 只生成文件，由 MDM 下发；不支持 Gemini CLI 和 Cursor |
| 生产选择 | 配置 + 自研分发。示例：各 AI 研发工具的企业托管配置；MDM 下发 |

### <a id="k30"></a>K30 AI 账号与浏览器管控

**让员工只能用公司账号访问 AI，并管住浏览器助手。**

允许访问一个 AI 网站，就同时允许了个人账号。数据会进入个人账号，企业无法删除。

MVP 能做到：

- 生成租户限制请求头、浏览器策略、客户端登录限制和 AWS Bedrock 策略。
- 从代理日志找出使用个人账号的用户。
- 检查浏览器扩展目录，列出白名单之外、权限过大的扩展。

```bash
uv run adss baseline compile examples/baseline.yaml --out <输出目录>
uv run adss baseline accounts <代理日志.csv> --company example.com
uv run adss baseline extensions <浏览器扩展目录>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 租户限制；客户端强制公司登录；浏览器助手和扩展白名单；云模型平台策略；个人账号统计 |
| 支持的控制 | [04](../chapters/04-employee-ai-assistants.md)：USE-04、USE-06；[21](../chapters/21-cloud-deployment-external-ai.md)：CLD-40、CLD-41、CLD-42、CLD-43、CLD-44 |
| 设计参考 | 各厂商租户限制文档 |
| 验证 | 自动化测试；**策略文件没有在真实租户、浏览器和 AWS 账号验证** |
| 局限 | 看不到手机和个人电脑；加入请求头需要能解密 TLS 的网关；上线前逐个服务实测 |
| 生产选择 | 配置 + 采购。示例：SWG / CASB 的请求头注入；MDM；企业浏览器策略 |

### <a id="k31"></a>K31 Agent 运行环境体检

**从 Agent 的位置实测：它能拿到什么凭证，能到达哪里。**

沙箱的配置常与预期不同。读配置文件不能证明隔离有效。

MVP 能做到：

- 在当前环境运行检查：凭证文件、环境变量、SSH Agent、集群令牌和容器引擎。
- 测试能否直接访问互联网和云元数据服务。
- 检查能否修改启动文件或 Agent 配置，从而影响以后的会话。
- 检查脚本只用标准库，可以在容器、CI 或云端会话中运行，再带回结果判定。它只报告名称和路径，不读取凭证的值。

```bash
uv run adss runtime --network                       # 体检当前环境
uv run adss runtime --sandbox                       # 体检 K14 沙箱
uv run adss runtime --script > probe.py             # 在别处运行，再用 --result 判定
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 从环境内部实测可读凭证、网络可达、主机接触面和隔离强度 |
| 支持的控制 | [13](../chapters/13-identity-access-secrets.md)：IAM-18；[21](../chapters/21-cloud-deployment-external-ai.md)：CLD-02、CLD-10、CLD-11、CLD-14、CLD-15、CLD-17 |
| 设计参考 | NVIDIA 和 Anthropic 的沙箱指南 |
| 验证 | 自动化测试；本机 |
| 局限 | 只测试列出的路径和地址；不尝试逃逸；不能代替渗透测试 |
| 生产选择 | 自研。示例：体检脚本；CIS 基准 |

### <a id="k32"></a>K32 云端研发环境检查

**检查仓库中会自动执行的配置，以及 CI 中的 AI Agent。**

打开一个仓库，就可能运行其中的命令。外部人员写的 Issue，也可能指挥有写权限的 CI Agent。

MVP 能做到：

- 检查开发容器、编辑器任务、终端环境变量和云端 Agent 的启动命令。
- 找出公开端口、主机凭证挂载和关闭工作区信任的设置。
- 检查 CI 工作流：外部触发、写权限、密钥、没有锁定的 Action 和直接拼接的外部文本。
- 指出编码和部署共用凭证的任务。

```bash
uv run adss cloud-check samples/cloud/bad
uv run adss cloud-check <自己的仓库>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查开发容器、编辑器自动任务、CI 工作流权限和云端 Agent 配置 |
| 支持的控制 | [05](../chapters/05-ai-assisted-development.md)：DEV-04；[20](../chapters/20-product-lifecycle.md)：PDL-17；[21](../chapters/21-cloud-deployment-external-ai.md)：CLD-02、CLD-03、CLD-04、CLD-06、CLD-07、CLD-26 |
| 设计参考 | Codespaces 自动执行研究 |
| 验证 | 自动化测试 |
| 局限 | 静态检查；看不到云平台和代码平台的在线设置 |
| 生产选择 | 自研规则 + 开源。示例：zizmor、actionlint；平台组织策略 |

### <a id="k26"></a>K26 AI 部署与行为基线检查

**检查 AI 应用的部署边界，并比对它的实际行为。**

推理服务、向量库和 Agent 常以默认配置上线：没有鉴权，对公网开放，以 root 运行。

MVP 能做到：

- 检查 Dockerfile、Compose 和 Kubernetes 清单。
- 找出特权容器、主机目录、明文密钥、没有锁定的镜像和执行远程代码的模型加载。
- 找出对外开放的 AI 服务，以及没有出站限制的工作负载。
- 把声明的域名、工具、模型和调用频率与审计日志比对，列出超出声明的行为。

```bash
uv run adss deploy-check samples/deploy/bad         # 应该得到发现
uv run adss behaviour <行为基线.yaml> --agent <Agent>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查容器、编排文件和推理服务暴露；把声明的工具、模型和出站与日志比对 |
| 支持的控制 | [09](../chapters/09-model-security.md)：MDL-08；[11](../chapters/11-ai-supply-chain.md)：SCM-06；[13](../chapters/13-identity-access-secrets.md)：IAM-18；[21](../chapters/21-cloud-deployment-external-ai.md)：CLD-02、CLD-09、CLD-10、CLD-11、CLD-12、CLD-13 |
| 设计参考 | Pod 安全标准；agent-sandbox |
| 验证 | 自动化测试 |
| 局限 | 静态检查，线上配置可能与文件不同；行为比对只看得到 ADSS 日志中的事件 |
| 生产选择 | 开源 + 自研规则。示例：Trivy、Checkov、Kyverno；Falco |

### <a id="k27"></a>K27 工作流编排审计

**检查 Dify 和 n8n 工作流中从外部输入到危险节点的路径。**

业务人员拖动几个节点，就能让外部邮件触发代码或 HTTP 请求。没有人评审画布。

MVP 能做到：

- 把画布当作数据流图。从不可信输入出发，查找到代码、HTTP 和工具节点的路径。
- 检查路径中间有没有人工节点。
- 找出明文密钥、由变量决定的请求地址、内网地址和没有鉴权的 Webhook。
- 提示导出文件中残留的测试数据。

```bash
uv run adss workflow-check samples/workflow/dify-bad.yml
uv run adss workflow-check samples/workflow/n8n-bad.json
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 解析编排平台的导出文件；找出从不可信输入到代码、HTTP 和工具节点的路径；检查明文密钥 |
| 支持的控制 | [21](../chapters/21-cloud-deployment-external-ai.md)：CLD-31、CLD-32、CLD-33、CLD-34 |
| 设计参考 | 污点分析 |
| 验证 | 自动化测试 |
| 局限 | 只支持 Dify 和 n8n；静态检查；n8n 的部分结构没有用官方资料核实 |
| 生产选择 | 自研。示例：Dify、n8n 导出文件 + 自研规则 |

### <a id="k29"></a>K29 AI 网关配置审计

**检查自建 AI 网关的配置、版本和在线行为。**

网关集中保存全部上游密钥和提示。它被攻破时，所有应用同时失守。

MVP 能做到：

- 检查 LiteLLM、One API 和 New API 的配置。
- 识别有公开漏洞或被植入恶意代码的 LiteLLM 版本。
- 找出写在文件中的主密钥、未批准的上游、正文日志、透传和外部回调。
- 对自己管理的网关在线测试：没有凭证能否访问，调用方能否指定上游。最多发送 5 个小请求，不尝试口令。

```bash
uv run adss gateway-check samples/gateway/litellm-bad.yaml
uv run adss gateway-check --probe <自己的网关地址> --token-env <保存令牌的变量名>
```

| 项目 | 内容 |
|---|---|
| 完整产品的能力 | 检查网关版本、主密钥、上游、日志、透传和管理接口；探测运行中的网关 |
| 支持的控制 | [09](../chapters/09-model-security.md)：MDL-12；[21](../chapters/21-cloud-deployment-external-ai.md)：CLD-35、CLD-36、CLD-37、CLD-38、CLD-39 |
| 设计参考 | 项目加固文档和安全公告 |
| 验证 | 自动化测试；本机网关 |
| 局限 | 只认识三种网关；其他网关只能在线测试 |
| 生产选择 | 自研规则。示例：项目加固文档 + 自研检查 |
