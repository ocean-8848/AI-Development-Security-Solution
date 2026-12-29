#!/bin/sh
# 在一台 macOS 或 Linux 电脑上安装安全编码规范和 Agent 基线。由设备管理工具以 root 运行，可以重复运行。
#   install-standard.sh <规范文件的目录> [基线文件的目录]
# 两个目录分别是 development-review coding-standard compile … 和 configuration-checks baseline compile … 的输出目录
# 用 Jamf Pro 时不写基线目录，托管设置由配置描述文件下发，见 deploy/workstation/jamf/README.md
# Windows：把 claude/CLAUDE.md 复制到 C:\Program Files\ClaudeCode\，把 secure_coding_standard.yaml 的位置写进变量 ADSS_STANDARD，把 codex/AGENTS.md 复制到 %USERPROFILE%\.codex\。
set -eu
STD=${1:?用法：install-standard.sh <规范目录> [基线目录]}
BASE=${2:-}
ROOT=${ADSS_ROOT:-}   # 只用于测试：安装到另一个根目录
[ -n "$ROOT" ] || [ "$(id -u)" = 0 ] || { echo "请以 root 运行" >&2; exit 1; }
case $(uname) in
  Darwin) CLAUDE="$ROOT/Library/Application Support/ClaudeCode"; HOMES="$ROOT/Users" ;;
  *)      CLAUDE="$ROOT/etc/claude-code"; HOMES="$ROOT/home" ;;
esac

put() { # 来源 目标。已有不同的文件时，先留一份备份
  [ ! -d "$2" ] || { echo "$2 是目录，不能放文件，没有安装" >&2; exit 1; }
  mkdir -p "$(dirname "$2")"
  if [ -f "$2" ] && ! cmp -s "$1" "$2"; then cp -p "$2" "$2.before-adss"; fi
  cp "$1" "$2.new"   # 分开写：用 && 连起来时，set -e 不会因为 cp 失败而停止
  chmod 644 "$2.new"
  mv "$2.new" "$2"
  echo "已安装 $2"
}

# 给 Agent 看的文字和检查用的规则来自同一个文件。两个目录中的版本不同时，不安装
RULES=secure_coding_standard.yaml
if [ -n "$BASE" ] && [ -f "$BASE/$RULES" ] && ! cmp -s "$STD/$RULES" "$BASE/$RULES"; then
  echo "规范目录和基线目录中的 $RULES 不是同一版本，没有安装。用同一个规范文件重新生成两个目录" >&2; exit 1
fi

put "$STD/claude/CLAUDE.md" "$CLAUDE/CLAUDE.md"
put "$STD/$RULES" "$CLAUDE/$RULES"   # 写代码后的 Hook 从这里读规则，不需要设置变量
if [ -n "$BASE" ]; then
  # 托管设置中的 TOOL_CALL_NORMS 写明动作规范文件放在哪里。先放文件，再放指向它的设置
  NORMS=$(sed -n 's/^ *"TOOL_CALL_NORMS": "\(.*\)",\{0,1\}$/\1/p' "$BASE/claude-managed-settings.json")
  [ -z "$NORMS" ] || [ -f "$BASE/tool-call-norms.yaml" ] || { echo "基线目录中没有托管设置需要的 tool-call-norms.yaml，没有安装基线。重新生成基线目录" >&2; exit 1; }
  if [ -f "$BASE/tool-call-norms.yaml" ]; then
    [ -n "$NORMS" ] || { echo "托管设置中没有 TOOL_CALL_NORMS，没有安装基线。清空基线目录后重新生成" >&2; exit 1; }
    put "$BASE/tool-call-norms.yaml" "$ROOT$NORMS"
  fi
  put "$BASE/claude-managed-settings.json" "$CLAUDE/managed-settings.json"
  put "$BASE/codex-requirements.toml" "$ROOT/etc/codex/requirements.toml"
  if [ -f "$BASE/codex-managed_config.toml" ]; then put "$BASE/codex-managed_config.toml" "$ROOT/etc/codex/managed_config.toml"; fi
fi

# Codex 只读用户目录中的 AGENTS.md。以该用户的身份写：员工把文件换成符号链接时，root 不会写到别处。
# 只替换标记之间的内容，保留员工自己的文字。
MERGE='
set -eu
f="$1/.codex/AGENTS.md"; new=$(cat); mkdir -p "$1/.codex"; [ -f "$f" ] || : > "$f"
b=$(grep -c "^<!-- adss:code-standard begin -->$" "$f" || :); e=$(grep -c "^<!-- adss:code-standard end -->$" "$f" || :)
if [ "$b$e" != 00 ] && [ "$b$e" != 11 ]; then echo "标记不成对，没有修改 $f" >&2; exit 1; fi
{ sed "/^<!-- adss:code-standard begin -->$/,/^<!-- adss:code-standard end -->$/d" "$f"; printf "%s\n" "$new"; } > "$f.adss-new"
mv "$f.adss-new" "$f"; echo "已安装 $f"'
bad=0
for h in "$HOMES"/*; do
  [ -d "$h" ] && [ ! -L "$h" ] || continue
  u=$(basename "$h")
  if [ -n "$ROOT" ]; then sh -c "$MERGE" sh "$h" < "$STD/codex/AGENTS.md" || bad=1
  elif [ "$(id -u "$u" 2>/dev/null || echo 0)" -ge 500 ]; then sudo -u "$u" sh -c "$MERGE" sh "$h" < "$STD/codex/AGENTS.md" || bad=1
  fi
done
exit $bad
