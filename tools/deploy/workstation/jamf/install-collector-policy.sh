#!/bin/sh
# 示例：Jamf Pro 策略中的脚本。软件包先把文件放好，再由它登记这台设备并安装采集器。可以重复运行，也用来升级。没有在真实的 Jamf Pro 上验证。
# 参数 4：中心服务的 https 地址。参数 5：批量登记口令，或这一台设备的登记令牌。参数 6：Python 3.11 或更新版本的绝对路径，由 root 拥有。
# 参数 7：平时不填。凭证失效、要重新登记一台设备时写 renew，参数 5 写管理员为它重新生成的令牌，策略的范围只选这一台。
# 这里以 root 运行目录中的脚本，所以先检查：目录、里面的全部文件和每一级上级目录都属于 root，其他用户不能写。不满足就退出，不运行任何东西
set -eu
SERVER=${4:-}; TOKEN=${5:-}; PY=${6:-}; MODE=${7:--}
[ -n "$SERVER" ] && [ -n "$PY" ] || { echo "策略的参数 4 写中心服务的地址，参数 6 写 Python 的绝对路径" >&2; exit 1; }
case $MODE in -|renew) ;; *) echo "参数 7 只能是 renew，或者不填" >&2; exit 1 ;; esac
DIR=${ADSS_ROOT:-}/Library/Application\ Support/EndpointInventoryInstall
[ -f "$DIR/install-collector.sh" ] && [ -f "$DIR/endpoint-collector.pyz" ] && [ -f "$DIR/endpoint-collector.plist" ] || { echo "没有找到采集器的文件：${DIR}。先安装软件包" >&2; exit 1; }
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
SERIAL=${INVENTORY_TEST_SERIAL:-$(/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformSerialNumber/ { print $4 }')}   # 变量只用于测试
[ -n "$SERIAL" ] || { echo "读不到序列号" >&2; exit 1; }
printf '%s' "$TOKEN" | sh "$DIR/install-collector.sh" "$DIR/endpoint-collector.pyz" "$MODE" "$PY" "$SERVER" "$SERIAL"
