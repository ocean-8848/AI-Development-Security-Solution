#!/bin/sh
# 示例：Jamf Pro 的 Extension Attribute。输出这台电脑上规范的版本和哈希，不读取其他内容。没有在真实的 Jamf Pro 上验证。
F="${ADSS_ROOT:-}/Library/Application Support/ClaudeCode/secure_coding_standard.yaml"   # ADSS_ROOT 只用于测试
if [ -f "$F" ]; then
  V=$(sed -n 's/^version: *//p' "$F" | head -n 1 | tr -d "\"'<>&" | cut -c 1-40)
  echo "<result>$V $(shasum -a 256 "$F" | cut -c 1-12)</result>"
else
  echo "<result>missing</result>"
fi
