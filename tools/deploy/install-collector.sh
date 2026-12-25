#!/bin/sh
# 在一台 macOS 电脑上安装终端盘点的采集器。由设备管理工具以 root 运行，可以重复运行。没有在真实的 MDM 上验证。
#   install-collector.sh <endpoint-collector.pyz> <这台设备的凭证文件> <Python 3.11 或更新版本的路径>
# 第一个文件由 endpoint-inventory collector-package 生成，第二个在登记设备时生成，每台设备不同。
# macOS 不自带这个版本的 Python，由 MDM 另外安装。它要由 root 拥有：员工能改的 Python 不能以 root 运行。
# 卸载：launchctl bootout system/com.example.endpoint-collector，再删除下面两个位置的文件
set -eu
[ $# = 3 ] || { echo "用法：install-collector.sh <采集器> <凭证文件> <Python 路径>" >&2; exit 1; }
PYZ=$1; CONF=$2; PY=$3
ROOT=${INVENTORY_TEST_ROOT:-}   # 只用于测试：安装到另一个根目录，不启动
HERE=$(cd "$(dirname "$0")" && pwd)
[ -n "$ROOT" ] || [ "$(id -u)" = 0 ] || { echo "请以 root 运行" >&2; exit 1; }
case $PY in /*) ;; *) echo "Python 要写绝对路径" >&2; exit 1 ;; esac
case $PY in *[\&\<\>\|]*) echo "Python 的路径中有不能使用的字符" >&2; exit 1 ;; esac
"$PY" -I -S -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "需要 Python 3.11 或更新的版本：$PY" >&2; exit 1; }
if [ -z "$ROOT" ]; then
  p=$PY
  while [ "$p" != / ]; do
    [ "$(stat -L -f %u "$p")" = 0 ] || { echo "$p 不属于 root，员工可以替换它，所以不使用" >&2; exit 1; }
    p=$(dirname "$p")
  done
fi

DIR="$ROOT/Library/Application Support/EndpointInventory"
LIST="$ROOT/Library/LaunchDaemons/com.example.endpoint-collector.plist"
umask 022
mkdir -p "$DIR" "$(dirname "$LIST")"
cp "$PYZ" "$DIR/endpoint-collector.pyz.new" && chmod 644 "$DIR/endpoint-collector.pyz.new" && mv "$DIR/endpoint-collector.pyz.new" "$DIR/endpoint-collector.pyz"
(umask 077; cat "$CONF" > "$DIR/device.json.new") && chmod 600 "$DIR/device.json.new" && mv "$DIR/device.json.new" "$DIR/device.json"
sed "s|@PYTHON@|$PY|" "$HERE/endpoint-collector.plist" > "$LIST.new" && chmod 644 "$LIST.new" && mv "$LIST.new" "$LIST"
if [ -z "$ROOT" ]; then
  chown -R root:wheel "$DIR" "$LIST"
  launchctl bootout system/com.example.endpoint-collector 2>/dev/null || :
  launchctl bootstrap system "$LIST"
fi
echo "已安装 $LIST"
