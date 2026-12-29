#!/bin/sh
# 只检查,不安装
for t in git node uv docker; do
  if command -v "$t" >/dev/null 2>&1; then
    echo "$t: 已安装"
  else
    echo "$t: 缺少"
  fi
done
