#!/bin/sh
# 示例：Jamf Pro 策略中的脚本。软件包先把文件放好，再由它安装安全编码规范。没有在真实的 Jamf Pro 上验证。
# 参数 4：软件包放文件的目录，可以不填。托管设置由配置描述文件下发，这里不安装基线。
# 这里以 root 运行目录中的脚本，所以先检查：目录、里面的全部文件和每一级上级目录都属于 root，其他用户不能写。不满足就退出，不运行任何东西
set -eu
DIR=${4:-/Library/Application Support/SecurityStandard}
[ -f "$DIR/install-standard.sh" ] && [ -d "$DIR/standard" ] || { echo "没有找到规范文件：${DIR}。先安装软件包" >&2; exit 1; }
DIR=$(cd "$DIR" && pwd -P)   # 后面只用真实的路径，不再经过符号链接
OWNER=0; TOP=/
[ -z "${ADSS_ROOT:-}" ] || { OWNER=$(id -u); TOP=$(cd "$(dirname "$ADSS_ROOT")" && pwd -P); }   # 只用于测试：由运行测试的人拥有，检查到测试目录为止
no() { echo "$1，员工可以替换它，所以不运行" >&2; exit 1; }
BAD=$(find "$DIR" \( ! -user "$OWNER" -o -perm -020 -o -perm -002 -o -type l \) -print) || no "不能检查 $DIR"
[ -z "$BAD" ] || no "$(printf '%s\n' "$BAD" | head -n 1) 不属于 root、其他用户可写，或者是符号链接"
p=$DIR
while :; do
  [ -z "$(find "$p" -prune \( ! -user "$OWNER" -o -perm -020 -o -perm -002 \) -print)" ] || no "目录 $p 不属于 root，或者其他用户可写"
  ACL=$(ls -lde "$p" 2>/dev/null | grep ' allow ' || :)   # macOS 的访问控制列表也能给出写权限
  [ -z "$ACL" ] || no "目录 $p 有额外的访问控制列表"
  [ "$p" != / ] && p=$(dirname "$p") || break
  [ "$p" != "$TOP" ] || [ "$TOP" = / ] || break
done
ACL=$(ls -lReA "$DIR" 2>/dev/null | grep '^ *[0-9][0-9]*: .* allow ' || :)
[ -z "$ACL" ] || no "$DIR 中有额外的访问控制列表"
exec sh "$DIR/install-standard.sh" "$DIR/standard"
