# 会影响现有部署的变化

从 2026 年 12 月起，开始、放行或改变一件事的步骤都要本人登录。只写人员代号不能证明是本人。只让一件事停下来的步骤不用登录，日志记下操作系统账号。

**登录和参数**

| 变化 | 受影响的部署 | 怎样改 |
|---|---|---|
| `--by` 必填，并在终端输入口令：`component-trust package refuse …`、`component-trust package accept …`、`component-trust registry rollback …`、`endpoint-inventory enroll …`、`endpoint-inventory revoke-device …`、`endpoint-inventory expected-devices …`、`endpoint-inventory reader …` | 调用这些命令的脚本 | 由有权限的人在终端运行，加上 `--by <人员>` |
| `endpoint-inventory expected-devices …` 要管理员登录 | 每天自动导入设备总表的定时任务 | 改用任务身份，见[没有人在场的定时任务](README.md#没有人在场的定时任务)。它只更新总表，不能登记或停用设备。不更新时，新设备不在覆盖率的总数中 |
| 人员目录不为空时要登录：`component-trust registry install …`、`content-protection retrieval load …`（登记数据源、增加成员组时）、`content-protection sensitive-data register …` 和 `content-protection sensitive-data register-table …`（替换已登记的内容时）、`credential-management put …`、`credential-management rollback …`、`credential-management confirm-revocation …`、`credential-management purge-tenant …`、`decision-review define …`、`development-review merge-request setup …` 的 `--apply` 和 `--undo`、`endpoint-inventory assign …`、`nonhuman-identity agent create …`、`nonhuman-identity offboarding add-task …`、`phishing-response drill …` | 没有写 `--by` 的脚本和定时任务 | 加 `--by <人员>`，由本人在终端输入口令。人员目录为空时不用登录，但要有人在终端前运行。这些命令不能交给任务身份 |
| `endpoint-inventory retest …` 的复核人要在人员目录中，并登录 | 用任意名字复测的做法 | 先用 `reviewer-directory add …` 登记复核人 |
| 新命令，人员目录不为空时也要登录：`credential-management revoke-at-provider …`、`credential-management add-place …`、`credential-management confirm-place …`、`credential-management remove-place …`、`component-trust marketplace export …` | 想把它们放进定时任务的团队 | 加 `--by <人员>`，由本人在终端输入口令。人员目录为空时可以不写 `--by`，但要有人在终端前运行。这些命令不能交给任务身份 |
| `component-trust package accept …` 必须写 `--days`，最多 90 天；放行一份需要评审的内容时，还要写 `--digest` | 长期放行的包 | 按 `component-trust package check …` 给出的哈希重新放行，到期前再看一次 |
| `component-trust registry revoke …` 只移除组件，不再装回旧版本 | 用撤销代替回滚的做法；升级前已经回滚、还没有同步的设备 | 停用用 `revoke`，装回旧版本用 `component-trust registry rollback …`。没有同步的设备重新安装一次 |
| 直接调用批准、处置、签发等函数的 Python 代码也要登录 | 自己写的集成脚本 | 先在同一个进程中调用 `human_approval.reviewers.sign_in` |

**凭证和接口**

| 变化 | 受影响的部署 | 怎样改 |
|---|---|---|
| 任务凭证绑定登录令牌中的客户端编号（`azp` 或 `client_id`），不看请求头 | 使用 `tool-gateway shared-mcp task …` 的客户端 | 把 `--client` 换成登录平台中的编号，重新登记任务。平台不提供编号时，在配置中写 `task_client: label`；这时编号可以伪造 |
| 读取令牌有范围。旧令牌没有范围，请求被拒绝 | 读取 `/v1/affected` 和 `/v1/coverage` 的仪表盘和工单系统 | 用 `endpoint-inventory reader <名称> --scope <范围> --by <管理员>` 重新签发 |
| `endpoint-inventory affected …` 和 `endpoint-inventory coverage …` 默认不含人名、设备编号和位置 | 读取这些列的脚本 | 命令加 `--names --by <安全人员>`；接口的令牌加范围 `names` |
| `/v1/telemetry` 的每一批必须写 `batch` 和 `sent`。发送时间相差 10 分钟以上时拒绝；7 天以前的事件不保存；不认识的字段丢弃并计数 | 自己写的上报程序 | 每批用一个新的 `batch`，重发时不变；校准设备的时钟 |
| 旧的中心服务不认识新采集器的报告，会拒绝其中一部分；旧采集器没有写到的位置算"这次没有读到" | 已经下发的采集器 | 先升级中心服务，再下发新采集器。换完之前，这些设备列为"不能确定" |
| `endpoint-inventory affected …` 在没有登记任何设备，也没有导入过 Fleet 的结果时返回 3，以前是 1；版本不能比较的设备列为"不确定"，以前列为"仍在" | 读取退出码或 `state` 的脚本 | 3 按"没有做完"处理。版本可以写范围，例如 `"npm:postmark-mcp@>=1.0.0 <1.0.17"`；`npm:x@latest` 不再接受 |
| 采集器 1.1.0 上报自己的版本和哈希。只有来自登记过的采集器的上报，才能证明组件已经移除。一个采集器都没有登记时，全部上报都是"来源未确认" | 已经下发的采集器；没有登记过采集器的中心服务 | 先升级中心服务，再运行 `endpoint-inventory approved-collector <文件> --by <管理员>` 登记新采集器，然后下发它。1.1.0 以前的采集器不能登记，没有升级的设备列为"来源未确认" |
| 编码规范是不是最新，与中心登记的批准版本比较 | `endpoint-inventory coverage …` 的使用者 | 用 `endpoint-inventory approved-standard <规范目录> --by <管理员>` 登记一次 |
| `endpoint-inventory affected …` 没有找到组件时返回 1，以前全部设备完整上报时返回 0。JSON 的结论从 `pass` 改为 `review`。Fleet 的结果也算：它确认组件仍在时返回 2；只导入过 Fleet 的结果、没有登记设备时，不返回 3 | 把 0 当作"没有受影响"的脚本 | 由人看回答中"没有读的位置"，再作结论 |
| `endpoint-inventory removal show …` 和 `endpoint-inventory removal export …` 返回 0 之前，每台设备还要有人检查其他位置；没有找到任何设备时返回 1。以前两种情况都可能返回 0 | 等退出码变为 0 才关闭工单的脚本；升级时已经完成的处置 | 检查以后运行 `endpoint-inventory removal mark <编号> places-checked <设备> --by <安全人员>` |
| `endpoint-inventory fleet …` 的结果有说明，或有没有读完的位置时，返回 1。以前只看不确定的设备和待核的项目 | 按退出码判断的定时任务 | 看输出中的说明 |
| 采集器 1.2.0 多读几处位置，例如更多编辑器的插件目录。没有读完的位置写明。旧采集器的上报没有这些位置，列为"不能确定" | 已经下发的采集器 | 先升级中心服务，再生成、登记和下发新采集器 |
| `credential-management check-external` 也报告已停用的条目，以及值已泄露或吊销的条目，返回 2。以前停用的条目只要 Vault 能回答就算正常，返回 0。`credential-management audit` 也报告还在使用的已泄露或吊销的值（KEY08，严重） | 定时检查 Vault 连接和审计密钥的任务 | 吊销旧值，再写入新值；不再使用的条目按清单处理。已停用的外部条目一直返回 2，处理完清单也一样；登记新值，或者确认误报并恢复以后才停止 |
| `credential-management put …`、`credential-management rollback …` 和 `credential-management link-external …` 拒绝已停用、泄露或吊销的值，也拒绝已经属于另一个值的提供方编号。换一个条目名称也拒绝。编号只比较 `key_…`、`proj_…/key_…`（OpenAI）和 `apikey_…`（Anthropic），其他写法不比较。以前只在同一个条目中拒绝，也不核对提供方编号 | 轮换时沿用旧的 `--upstream` 的脚本 | 在提供方生成新密钥，写新的编号 |
| `credential-management disable …` 停用外部 Vault 的条目时，读取现在的版本和最多 20 个以前的版本，读到的值全部列为等待吊销。没有读到的版本也列入清单，由人确认以后才能登记新值。比最近使用的版本更早的例外：没有读到时只写明，不列入清单。停用时没有读完、以后才读取的，没有这个例外 | 使用外部 Vault 的团队 | 用 `credential-management pending-revocations` 查看，在提供方核对，再运行 `credential-management confirm-revocation …`。Vault 没有回答时，先运行 `credential-management check-external` |
| `component-trust registry submit …` 拒绝不是普通文件的内容，以及含特殊符号或以点开头的文件名。以前只拒绝符号链接 | 组件中有这类文件的发布者；以前批准的、文件名不合规则的组件，不能再安装、同步和导出 | 改名或删除后提交新版本。`component-trust registry rescan` 列出文件名不合规则的组件 |
| MCP 的启动命令中有不认识的选项，而且因此看不出安装的是哪个包时，或者命令太长没有读取时，`component-trust scan` 报 M006，由人核对。`endpoint-inventory affected …` 把这台设备列为"不确定"或"未知" | 用包启动器的不常见选项配置 MCP Server 的团队 | 能去掉的选项去掉，把命令写短；其他的由人核对安装的是哪个包 |
| 含符号链接的目录，指纹算法变了 | 以前登记的这类 Skill，会显示"已变更" | 检查内容后重新安装。只有普通文件的目录不受影响 |

**定时任务和配置**

| 变化 | 受影响的部署 | 怎样改 |
|---|---|---|
| 没有人登录时，新的或改过的知识库文档进隔离区；权限同步只减少读者，不增加 | 每晚自动导入知识库的任务 | 安排人用 `content-protection retrieval release-batch …` 放行。这一步不能交给任务身份：放行要由人看过内容。导入本身照常定时运行 |
| 结果出口的配置要写绝对路径，放在被检查的仓库之外，不能让所有用户都可写；默认不发往内网和本机 | 设置了 `RESULT_OUTLET` 的电脑和流水线 | 移动文件；内网接收端写进 `internal_hosts`。重新发送被拒绝的结果改用 `python -m human_approval.result_retry --by <人员>`，定时任务用任务身份 |
| 编码规范的 `needs` 规则，Python 必须写 `module` | 有自己的规范文件的企业 | 每条规则加上模块名，例子在 `examples/company-standard/rules.yaml` |
| `needs` 规则看到调用还不够：Python 函数中返回值要用于判断，每条返回路径之前都要经过调用 | 有自己的规范文件的企业 | 服务在失败时抛出异常的，规则加 `result: raises`；提前拒绝时返回 4xx 或抛出异常 |
| 结果出口不读 `HTTPS_PROXY` 等环境变量 | 要经过代理才能访问接收端的电脑和流水线 | 在出口配置中写 `proxy: http://<代理>:<端口>`，例子在 `examples/result-outlet.yaml` |
| `configuration-checks client-access check --gateway <地址>` 按字段判断 Codex 的托管文件：要有 `allowed_chatgpt_workspaces`，并且 `allowed_login_methods = ["chatgpt"]`。以前文件中有 `chatgpt` 这个词就算通过 | 用这个命令检查 Codex 的电脑 | 用 `configuration-checks baseline compile …` 重新生成并下发 `requirements.toml` |
| `configuration-checks cloud-development …` 提醒仓库改变了模型的请求地址（I022，中级，退出码 1） | 仓库中写了网关地址的项目 | 确认地址是公司网关；把它写进托管配置，仓库中不写 |
| 设置了 `RESULT_OUTLET` 时，`incident-response detection run` 也送出告警 | 已经配置出口的检测主机 | 接收端按 `tool` 区分：告警是 `incident-response` |
| `component-trust scan … --llm off` 没有发现问题时，结果是"需要人看"（退出码 1），以前是 0。`component-trust install …` 和 `tool-gateway policy pin …` 加 `--llm off` 时，要由本人在终端中确认 | 关闭大模型的脚本和流水线 | 配置模型；或者加 `--fail-on reject`，只拦住"拒绝" |
| `component-trust scan` 单独扫描没有 MCP Server 的客户端配置时，整个文件交给大模型判断；加 `--llm off` 时结果是"需要人看"（退出码 1）。以前都是"通过" | 扫描 `.claude/settings.json`、`~/.claude.json` 等文件的人 | `~/.claude.json` 中可能有历史记录。发送前会脱敏，`env` 和 `headers` 只给名称。不想发送时加 `--llm off` |
| `configuration-checks model-gateway …` 按网关项目自己的公告比较每一段受影响的版本，也查 Portkey、agentgateway 和 ContextForge。以前 LiteLLM 1.112.2 等版本能通过，还会作为升级目标。`--versions` 只补充自带的表，不能关闭或降低已公布的公告。1.113.0 和 1.114.0 的 nightly、dev 标签按受影响的版本报告 | 自建网关的团队 | 按报告中的升级目标更新 |
| `configuration-checks model-gateway …` 单独检查没有漏洞的 ContextForge、agentgateway 镜像，或 Helm values 中的 LiteLLM 时，结果是通过，并说明只比较了版本。以前报错（退出码 3） | 按退出码判断的流水线 | 不把这个结果当作设置已经检查 |
| LiteLLM 把设置放进数据库（`STORE_MODEL_IN_DB`）时转人工（G019）。变量写在 `env_file`、`.env`、同一目录的 ConfigMap 或 `environment_variables` 中也能看到；来源读不到或者是 Secret 时，写"无法判断" | 使用 LiteLLM 的团队 | 直接写明 `STORE_MODEL_IN_DB` 的值，可以消除"无法判断"。只关闭它不够：LiteLLM 仍然读取数据库中的 MCP Server 和搜索工具，要在管理界面核对 |
| LiteLLM 的 `mcp_servers` 和 `include` 的文件会检查。没有安装 `component-trust`、文件读不到或结构不对时，只有这一部分转人工。明文凭证不论长短都报告（M003，高） | 使用 LiteLLM 的团队 | 安装 `configuration-checks[scanner]`；把凭证改为 `os.environ/<变量名>` |
| G019、G038 和 MCP 发现的文字变了，已接受的条目可能重新出现 | 用 `configuration-checks repository <仓库> --baseline <文件>` 的团队 | 看过后重新登记 |
| `configuration-checks deployment …` 检查任意资源中的 Pod，例如 RayCluster、InferenceService 和 Argo Workflow；读不出 Pod 的种类转人工（B028）。Workflow 改变所引用模板的 Pod，或者一个清单超过 500 个 Pod 时，也转人工 | 用 Kubernetes 运行 AI 的团队 | 按提示修正；把引用的 WorkflowTemplate 和 ServingRuntime 放在同一目录检查 |
| `configuration-checks deployment …` 和 `configuration-checks repository` 读取 `kustomization.yaml`。其中的 Helm chart、远程资源和 JSON 补丁转人工（B028）。以前跳过，所以有的仓库从通过变为需要人看 | 使用 Kustomize 的团队 | 先运行 `kustomize build`，再检查输出的文件 |
| 基线文件中的 `extra` 和最外层的 `bedrock` 报错（退出码 3）。以前接受，但是没有作用 | 写过这两项的管理员 | 删除 `extra`，把其中的设置另外下发；把 `bedrock` 移到 `login` 中 |
| `login`、`login.bedrock`、`login.microsoft` 和 `browser` 中不认识的字段也报错。`codex_gateway`、`codex_token_env` 要和 `gateway` 一起写。`tool_call_norms.path` 要写到文件名 | 维护基线文件的管理员 | 按错误提示改正拼写，再重新生成 |
| `deploy/install-standard.sh` 在复制失败、目标是目录，或基线目录中缺少需要的 `tool-call-norms.yaml` 时停止，返回失败，不安装托管设置。以前会显示"已安装" | 用这个脚本下发的设备管理 | 看策略日志中的原因，重新生成基线目录后再运行 |
| `development-review prototype …` 也用编码规范检查，把模型回答交给 Shell 或 SQL 时不通过。能认出更多直接的写法，例如 `exec(answer)`、`outerHTML` 和 `insertAdjacentHTML`，也检查 `.htm` 文件 | 检查原型的团队 | 按文件和行修改 |
| 自带的示例编码规范改了 CS02、CS09 和 CS10 的检查规则。用 MD5 计算 ETag，或写明 `usedforsecurity=False`，不再提示 | 直接使用示例规范的电脑 | 重新下发。重新下发之前，结果中不再写"与工具自带的示例相同"。公司自己的规范不受影响 |
| Agent 运行 `git commit` 和 `git push` 之前，Hook 检查将要发出的新增内容、提交说明和标签说明。真实厂商格式的密钥和有内容的私钥，拒绝。网址中的密码、JWT、`Authorization` 头、代码中的密码，以及用注释关闭了检查的行，询问。同一行中先改写历史或合并，或者分支名写成变量时，查看所有还没有推送的提交，有发现就询问；当前分支上的真实密钥仍然拒绝。Codex 不能询问，所以都拒绝 | 使用 `coding-agent-hooks` 的开发者 | 从文件和还没有推送的提交中去掉密钥。写文件、撤回改动、改写提交、提交和推送，分成几条命令运行 |
| 审计日志的末尾被删掉、文件被清空或换成旧的副本时，校验不通过（退出码 2），检测产生严重告警 UC-00，标题改为"审计日志被修改或缺少记录" | 保存审计日志的主机；按标题匹配告警的系统 | 有意轮换或恢复以后，由管理员或安全人员在终端运行 `tool-gateway policy verify --accept <原因> --by <人员>`。看过上次和现在的条数，再输入 `accept`；其他输入都是"未接受"（退出码 2）。它不能放进无人值守的脚本，Hook 也拒绝 Agent 运行它 |
| 检查命令读到空内容时不再回答"通过"：空文件和空的标准输入报错（退出码 3），空目录写"没有内容可检查"（退出码仍是 0） | 用这些命令的脚本 | 先确认文件已经生成；空目录的结果不能用于 `ai-asset-registry record-check …` |
| 两个提交之间没有改动时，`development-review changes …` 和 `development-review merge-request run …` 报错（退出码 3），以前是 0；`incident-response detection ingest …` 读到空文件时也报错 | 用这些命令的流水线和定时任务 | 先取到最新的目标分支。没有外部事件时，不运行导入 |
| 误报申诉在结果出口中的 `id` 以 `-D` 结尾；没有申诉的编号是判定本身。Hook 的每次拒绝和询问也会送出 | 设置了 `RESULT_OUTLET` 的开发者电脑 | 接收端按 `tool` 和 `events` 区分。不想收 Hook 的事件时，不在这些电脑上设置变量 |
| Agent 修改流水线文件、Hook 配置和托管设置时要本人确认；Codex 中直接拒绝 | 使用 `coding-agent-hooks` 的开发者 | 在 Claude Code 中看过后确认；在 Codex 中让 Agent 写成补丁文件，由本人应用 |
| 应用或 Agent 的卡片在 `derived_from` 中写了知识库或数据集时，来源没有批准就不能批准它 | 有这类卡片的资产，重新批准时 | 先批准来源。已经给出的批准仍然有效 |
| 模型的 `derived_from` 只能写模型。写知识库、应用或 SaaS 时不能批准 | 用这些内容训练的模型，重新批准时 | 把内容登记为数据集（`type: dataset`），写进模型的 `training_data` |
| 写了来源的资产，批准也对应上游的卡片 | 升级时只有一部分人批准过的资产 | 已经签字的人重新批准一次 |
| 资产登记后不能改变名称和类型，名称不能写成资产编号的形式 | 用变更来改名的做法 | 登记新的资产，再停用旧的 |
| 资产卡片的 `required_checks` 没有写成列表时不登记，并说明是哪个文件 | 写成一个词或键值的卡片 | 写成列表，例如 `[deployment]` |
| 用公共的读取程序读的 YAML 配置，别名展开后过大或嵌套过深时报错（退出码 3），例如资产卡片、验收定义、外部应用的批准清单和网关策略。有的命令还没有这个限制，例如 `configuration-checks workflow`、`configuration-checks cloud-development` 和 `configuration-checks client-access` | 大量使用别名的配置 | 减少别名，或分成几个文件。不要用没有限制的命令检查来源不明的文件：很小的文件，展开后也可能非常大 |
| `component-trust scan` 也检查规则文件用 `../` 导入的文件，例如 `sub/CLAUDE.md` 中的 `@../CLAUDE.md`。以前漏掉 | 子目录中有规则文件的仓库 | 按报告修改；结果可能比以前严 |
| 导入的结论中有"不通过"或"需要人看"的内容时，以前版本留下的包的"通过"都变为"没有检查过" | 使用 `component-trust verdicts import …` 的电脑 | 用 `component-trust package check …` 重新检查一次 |
| `component-trust package lookup …` 没有写 `--digest` 时，不会回答"通过" | 自己写的安装检查 | 传入将要安装的文件的 SHA-256 |
| 门禁模式下，没有完成的审计写成失败 | 用 `gate` 模式、没有配置模型的合并请求审计 | 配置模型；急需合并时由安全人员运行 `development-review merge-request accept-gaps …` |
| `scp`、`rsync` 传到别的机器也算上传；认不准的收款地址要人工确认 | 使用 `norms` 的网关和 LiteLLM 插件；策略网关 | 把公司的机器写进规范的 `allowed_targets`；用 `content-protection intent payment-address add` 登记公司的地址 |
| 服务停着时，到期的会话记录不会清理 | 不是一直运行的网关 | 安装 `deploy/conversation-purge.plist` 或 `deploy/conversation-purge.cron` |
| 凭证代理是独立的工具 `credential-proxy`，不再是 `execution-isolation` 的子命令，旧写法不转发。令牌的受众 `adss-cred-proxy` 和日志中的组件名 `credproxy` 没有改：已有的授权、密钥库条目和审计日志继续有效 | 运行凭证代理的服务器；用到这条命令的脚本和镜像 | 安装 `credential-proxy[identity,vault]`，命令前面不再写 `execution-isolation`，参数不变，例如 `credential-proxy serve <配置>`。身份和密钥不用重新登记 |
| Jamf 示例脚本先检查目录的所有者和权限，不满足就退出 | 用 `deploy/jamf/install-standard-policy.sh` 下发规范的企业 | 目录、文件和每一级上级目录改为属于 root，其他用户不能写 |
