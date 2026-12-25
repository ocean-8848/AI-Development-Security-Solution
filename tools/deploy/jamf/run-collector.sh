#!/bin/sh
# Jamf Pro 策略中的脚本：运行一次已经安装的采集器。没有在真实的 Jamf 上验证。其他 MDM 用同类做法：以 root 定时运行一个脚本。
# 策略：触发条件 Recurring Check-in，执行频率 Once every day。
# 已经用 install-collector.sh 安装了 LaunchDaemon 时，不需要这个策略。
# 参数 4：Python 3.11 或更新版本的绝对路径，由 root 拥有
set -eu
DIR=${INVENTORY_TEST_DIR:-/Library/Application Support/EndpointInventory}
PY=${4:-}
case $PY in /*) ;; *) echo "策略的参数 4 要写 Python 的绝对路径" >&2; exit 1 ;; esac
exec "$PY" -I -S "$DIR/endpoint-collector.pyz" --config "$DIR/device.json" --status "$DIR/status.json" --send
