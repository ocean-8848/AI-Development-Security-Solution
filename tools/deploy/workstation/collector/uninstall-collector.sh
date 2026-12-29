#!/bin/sh
# 从一台 macOS 电脑上卸载终端盘点的采集器，连同设备凭证。由设备管理工具以 root 运行，可以重复运行。没有在真实的 MDM 上验证。
# 卸载以后，在中心服务停用这台设备：endpoint-inventory revoke-device <设备编号> --by <管理员>。不停用时，它列为“停止上报”
set -eu
ROOT=${INVENTORY_TEST_ROOT:-}   # 只用于测试：从另一个根目录删除，不停止服务
[ -n "$ROOT" ] || [ "$(id -u)" = 0 ] || { echo "请以 root 运行" >&2; exit 1; }
[ -n "$ROOT" ] || launchctl bootout system/com.example.endpoint-collector 2>/dev/null || :
rm -f "$ROOT/Library/LaunchDaemons/com.example.endpoint-collector.plist" "$ROOT/var/log/endpoint-collector.log"
rm -rf "$ROOT/Library/Application Support/EndpointInventory" "$ROOT/Library/Application Support/EndpointInventoryInstall"
echo "已卸载采集器"
