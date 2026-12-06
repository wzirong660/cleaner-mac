#!/bin/bash
# 跑全部测试（临时目录，不动真实数据）
cd "$(dirname "$0")/.." || exit 1
exec /usr/bin/python3 -m unittest discover -s tests -v
