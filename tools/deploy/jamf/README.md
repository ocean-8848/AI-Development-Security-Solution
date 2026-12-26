# 用 Jamf Pro 下发

这是唯一的入口。它说明三件事：下发 Agent 的托管设置，安装编码规范，运行终端盘点的采集器。

这是示例，按 Jamf、Anthropic 和 OpenAI 的官方文档写成（2026 年 12 月打开，Jamf 文档为 11.20 至 11.35 版）。**没有在真实的 Jamf Pro 上验证。** Intune、Kandji 等产品用同类做法：配置描述文件加脚本。

| 内容 | Jamf Pro 中用什么 | 本仓库的文件 |
|---|---|---|
| Claude Code、Codex、Chrome 和 Edge 的托管设置 | 配置描述文件 | `configuration-checks baseline compile <基线文件> --out <目录>` 生成的文件，见第 2 节 |
| 编码规范（`CLAUDE.md`、规则文件、`AGENTS.md`） | 软件包加策略中的脚本 | `../install-standard.sh`、`install-standard-policy.sh` |
| 终端盘点的采集器 | 策略中的脚本 | `../install-collector.sh`、`../endpoint-collector.plist`、`run-collector.sh` |
| 每台电脑的状态 | 扩展属性 | 三个 `extension-attribute-*.sh` |

设置由系统管理，员工不能用自己的设置覆盖，所以用描述文件。规范是文件，描述文件不能写入，所以用脚本。

## 1. 生成文件

```bash
uv run development-review coding-standard compile --standard <规范文件> --out out/standard
uv run configuration-checks baseline compile <基线文件> --out out/baseline      # 基线的 coding_standard 写同一个规范文件
plutil -create xml1 out/com.openai.codex.plist
plutil -insert requirements_toml_base64 -string "$(base64 < out/baseline/codex-requirements.toml | tr -d '\n')" out/com.openai.codex.plist
plutil -insert config_toml_base64 -string "$(base64 < out/baseline/codex-managed_config.toml | tr -d '\n')" out/com.openai.codex.plist
```

基线没有写 `login.gateway` 时，没有 `codex-managed_config.toml`，不运行最后一行。

## 2. 下发托管设置

在 Computers > Configuration profiles 新建描述文件，选 Application & Custom Settings 中的 Upload [来源](https://learn.jamf.com/r/en-US/technical-articles/Deploying_Custom_Computer_Configuration_Profiles_Using_the_Application_and_Custom_Settings_Payload)。每个描述文件只放一个 PLIST。文件名去掉 `.plist` 就是首选项域：

| 首选项域 | 文件 | 来源 |
|---|---|---|
| `com.anthropic.claudecode` | `out/baseline/com.anthropic.claudecode.plist` | [Claude Code 文档](https://code.claude.com/docs/en/managed-settings.md) |
| `com.openai.codex` | `out/com.openai.codex.plist` | [Codex 文档](https://learn.chatgpt.com/docs/enterprise/managed-configuration) |
| `com.google.Chrome` | `out/baseline/com.google.Chrome.plist` | Chrome 企业策略 |
| `com.microsoft.Edge` | `out/baseline/com.microsoft.Edge.plist` | Edge 企业策略 |

再在 Scope 中选择电脑。先选一个小组试用。

描述文件优先于 `managed-settings.json`。默认情况下，有描述文件时，Claude Code 不读取那个文件。Codex 的描述文件也优先于 `/etc/codex/` 中的文件。所以这里只用描述文件，不再安装基线目录。

## 3. 安装规范文件

1. 做一个软件包，把 `out/standard` 和 `install-standard.sh` 放到 `/Library/Application Support/SecurityStandard/`，再上传到 Jamf Pro：

   ```bash
   mkdir -p out/root && cp -R out/standard out/root/ && cp deploy/install-standard.sh out/root/
   pkgbuild --root out/root --identifier com.example.security-standard --version <规范版本> --install-location "/Library/Application Support/SecurityStandard" out/standard.pkg
   ```

2. 上传 `install-standard-policy.sh`。需要换目录时，用参数 4。

   策略以 root 运行这个目录中的 `install-standard.sh`。所以目录、其中的全部文件和每一级上级目录必须属于 root，普通用户不能写。否则员工改一个文件，就能以 root 运行自己的命令。脚本先检查这一点，不满足就退出，不安装。不要把目录放在 `/Users`、`/tmp` 或 `/usr/local` 下。`pkgbuild` 默认把文件的所有者写成 root。
3. 新建策略：Packages 中加入软件包，Scripts 中加入脚本，顺序在软件包之后 [来源](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Running_Scripts_Using_a_Policy)。脚本由 root 运行 [来源](https://learn.jamf.com/r/en-US/jamf-100-course-current/Lesson_25)。
4. 触发条件和频率：建议每天一次，被改动的文件会恢复。

## 4. 运行终端盘点的采集器

先按仓库 `docs/agent-security.md` 的"全公司盘点和受影响范围"生成采集器，并登记设备。再选一种方式定时运行：

| 方式 | 在 Jamf Pro 中怎样做 | 文件 |
|---|---|---|
| 推荐 | 用策略运行一次安装脚本。脚本安装每 6 小时运行一次的 LaunchDaemon | `../install-collector.sh`、`../endpoint-collector.plist` |
| 另一种 | 用策略运行脚本：触发条件 Recurring Check-in，频率 [Once every day](https://learn.jamf.com/r/en-US/jamf-pro-documentation-11.21.0/Execution_Frequency_for_Policies)。参数 4 写 Python 路径 | `run-collector.sh` |

覆盖率的总数来自[设备清单 API](https://developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory)：`endpoint-inventory expected-devices --jamf <地址> --by <管理员>`。API 的路径随版本改变，默认是 v4。旧版本用 `--token-path` 和 `--inventory-path` 指定。

## 5. 查看每台电脑的状态

新建[扩展属性](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Extension_Attribute_Input_Types_macOS)，输入类型选 Script。电脑每次提交清单时运行脚本，所以结果比实际情况晚。

| 目的 | 数据类型和智能分组条件 | 文件 |
|---|---|---|
| 规范的版本和哈希 | String。版本不对，或者是 `missing` | `extension-attribute-standard-version.sh` |
| 多久没有上报 | Integer。大于 48，或等于 -1 | `extension-attribute-report-age.sh` |
| 模型地址是不是公司网关 | String。包含"外部地址" | `extension-attribute-model-address.sh` |

后两个只读采集器写的 `status.json`：上次成功的时间和模型地址的主机名。本机管理员可以改写它。准确的结论以中心服务为准。中心服务的 `endpoint-inventory coverage` 也列出每台电脑的规范状态，字段与 `development-review coding-standard check --host --format json` 的 `standard` 相同。

## 没有验证和没有解决的部分

- 没有在真实的 Jamf Pro、真实的员工电脑上运行过。
- **需要核实**：Jamf 传给脚本的前三个参数是固定的，自己的参数从 4 开始。官方文档的例子用 `$4`，没有找到完整的说明。
- **需要核实**：触发条件和频率的选项名称，以自己的 Jamf Pro 版本为准；智能分组对整数的比较条件；"完全磁盘访问权限"描述文件对 Python 的写法。
- `configuration-checks baseline check <基线文件>` 读取 Claude Code 的描述文件，不读取 Codex 的描述文件。Codex 只用描述文件时，它会报告托管文件缺失。
- **没有解决**：怎样把每台设备不同的凭证文件安全地送到设备。不要用扩展属性和载荷变量传凭证：能看清单的人和本机用户可能读到它。试点时由管理员逐台放置。
