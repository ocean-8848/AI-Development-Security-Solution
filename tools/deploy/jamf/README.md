# 用 Jamf Pro 下发

这是示例，按 Jamf、Anthropic 和 OpenAI 的官方文档写成（2026 年 12 月打开）。**没有在真实的 Jamf Pro 上验证。** Intune、Kandji 等产品用同类做法：配置描述文件加脚本。

分两部分下发：

| 内容 | Jamf Pro 中用什么 | 为什么 |
|---|---|---|
| Claude Code 和 Codex 的托管设置 | 配置描述文件 | 由系统管理，员工不能用自己的设置覆盖 |
| 编码规范（`CLAUDE.md`、规则文件、`AGENTS.md`） | 软件包加策略中的脚本 | 这些是文件，描述文件不能写入 |

## 1. 生成文件

```bash
uv run development-review coding-standard compile --standard <规范文件> --out out/standard
uv run configuration-checks baseline compile <基线文件> --out out/baseline      # 基线的 coding_standard 写同一个规范文件
plutil -convert xml1 -o out/claude.plist out/baseline/claude-managed-settings.json
plutil -create xml1 out/codex.plist
plutil -insert requirements_toml_base64 -string "$(base64 < out/baseline/codex-requirements.toml | tr -d '\n')" out/codex.plist
```

## 2. 下发托管设置

在 Computers > Configuration profiles 新建描述文件，选 Application & Custom Settings 中的 Upload [来源](https://learn.jamf.com/r/en-US/technical-articles/Deploying_Custom_Computer_Configuration_Profiles_Using_the_Application_and_Custom_Settings_Payload)。每个描述文件只放一个 PLIST：

| 首选项域 | 文件 | 来源 |
|---|---|---|
| `com.anthropic.claudecode` | `claude.plist` | [Claude Code 文档](https://code.claude.com/docs/en/managed-settings.md) |
| `com.openai.codex` | `codex.plist` | [Codex 文档](https://learn.chatgpt.com/docs/enterprise/managed-configuration) |

再在 Scope 中选择电脑。先选一个小组试用。

描述文件优先于 `managed-settings.json`。默认情况下，有描述文件时，Claude Code 不读取那个文件。所以这里只用描述文件，不再安装基线目录。

## 3. 安装规范文件

1. 做一个软件包，把 `out/standard` 和 `install-standard.sh` 放到 `/Library/Application Support/SecurityStandard/`，再上传到 Jamf Pro：

   ```bash
   mkdir -p out/root && cp -R out/standard out/root/ && cp deploy/install-standard.sh out/root/
   pkgbuild --root out/root --identifier com.example.security-standard --version <规范版本> --install-location "/Library/Application Support/SecurityStandard" out/standard.pkg
   ```

2. 上传 `install-standard-policy.sh`。需要换目录时，用参数 4。
3. 新建策略：Packages 中加入软件包，Scripts 中加入脚本，顺序在软件包之后 [来源](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Running_Scripts_Using_a_Policy)。脚本由 root 运行 [来源](https://learn.jamf.com/r/en-US/jamf-100-course-current/Lesson_25)。
4. 触发条件和频率：建议每天一次，被改动的文件会恢复。选项的名称需要核实，以自己的 Jamf Pro 版本为准。

## 4. 查看每台电脑的版本

新建一个 Extension Attribute，类型选 Script，内容用 `extension-attribute.sh`。电脑每次提交清单时，它输出规范的版本和哈希 [来源](https://learn.jamf.com/r/en-US/jamf-pro-documentation-current/Extension_Attribute_Input_Types_macOS)。版本不对的电脑可以据此分组。

## 没有验证的部分

- 没有在真实的 Jamf Pro、真实的员工电脑上运行过。
- 需要核实：Jamf 传给脚本的前三个参数是固定的，自己的参数从 4 开始。官方文档的例子用 `$4`，没有找到完整的说明。
- `configuration-checks baseline check <基线文件>` 只看文件，不读描述文件。只用描述文件时，它会报告 Claude Code 和 Codex 的托管文件缺失。用 Claude Code 的 `/status` 查看生效的来源。
