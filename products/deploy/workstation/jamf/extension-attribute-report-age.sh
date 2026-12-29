#!/bin/zsh --no-rcs
# Jamf Pro 扩展属性：距离上一次成功上报的小时数。数据类型选 Integer。没有在真实的 Jamf 上验证。
# -1 表示从来没有成功上报，或者状态文件读不出。智能分组用两个条件：大于 48，或者等于 -1。
# 需要 macOS 12 或更新版本的 plutil（-extract … raw）
FILE=${INVENTORY_STATUS:-/Library/Application Support/EndpointInventory/status.json}
hours=-1
sent=$( /usr/bin/plutil -extract sent raw -o - "$FILE" 2>/dev/null ) &&
  at=$( /bin/date -j -u -f '%Y-%m-%dT%H:%M:%SZ' "$sent" +%s 2>/dev/null ) &&
  hours=$(( ( $( /bin/date +%s ) - at ) / 3600 ))
echo "<result>$hours</result>"
