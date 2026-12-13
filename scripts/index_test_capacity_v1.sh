#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
if ! grep -qF '(test_capacity_v1.md)' records/experiment_index.md; then
    printf '\n- [实验三 · 正式测试容量扫描、等预算对照与满槽损失](test_capacity_v1.md)\n' >> records/experiment_index.md
fi
