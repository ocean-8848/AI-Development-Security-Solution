#!/bin/sh
# 示例：Jamf Pro 策略中的脚本。软件包先把文件放好，再由它安装安全编码规范。没有在真实的 Jamf Pro 上验证。
# 参数 4：软件包放文件的目录，可以不填。托管设置由配置描述文件下发，这里不安装基线。
set -eu
DIR=${4:-/Library/Application Support/SecurityStandard}
[ -f "$DIR/install-standard.sh" ] && [ -d "$DIR/standard" ] || { echo "没有找到规范文件：${DIR}。先安装软件包" >&2; exit 1; }
exec sh "$DIR/install-standard.sh" "$DIR/standard"
