#!/usr/bin/env bash
set -eo pipefail
cd "$(dirname "$0")/.."
python -m py_compile scripts/slot_test_v1.py scripts/replay_slots.py
python -u scripts/slot_test_v1.py 2>&1 | tee records/experiment3_slot_test_v1.log
if ! grep -qF '(slot_test_v1.md)' records/experiment_index.md; then
    printf '\n- [实验三 · 固定参数测试](slot_test_v1.md) · [结果](../results/experiment3/slot_test_v1/summary.csv)\n' >> records/experiment_index.md
fi
