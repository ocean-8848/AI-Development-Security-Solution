#!/bin/zsh --no-rcs
# Jamf Pro 扩展属性：AI 客户端的模型地址是不是都指向公司网关。数据类型选 String。没有在真实的 Jamf 上验证。
# 结果：“正常”；“外部地址：a.example、b.example”；“未知”（没有成功上报过）。智能分组用条件：包含“外部地址”。
# 内容来自采集器上一次成功的上报，所以要和“上报小时数”一起看
GATEWAYS=( ai-gw.corp.example )     # 改为公司网关的主机名，可以写多个
[[ -n "$INVENTORY_GATEWAYS" ]] && GATEWAYS=( ${=INVENTORY_GATEWAYS} )   # 只用于测试
FILE=${INVENTORY_STATUS:-/Library/Application Support/EndpointInventory/status.json}
result=未知
if count=$( /usr/bin/plutil -extract hosts raw -o - "$FILE" 2>/dev/null ) && [[ "$count" == <-> ]]; then
  other=()
  for (( i = 0; i < count; i++ )); do
    host=$( /usr/bin/plutil -extract "hosts.$i" raw -o - "$FILE" 2>/dev/null )
    (( ${GATEWAYS[(Ie)$host]} )) || other+=( "$host" )
  done
  if (( ${#other} )); then result="外部地址：${(j:、:)other}"; else result=正常; fi
fi
echo "<result>$result</result>"
