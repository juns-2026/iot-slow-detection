#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=results/experiment3/bmv2/joint_v1
mkdir -p "$out" records
(
    python -u scripts/map_planter_v1.py
    python -u scripts/slot_vectors_v1.py
    python -u scripts/joint_vectors_v1.py
    python -u scripts/verify_joint_v1.py
    p4c-bm2-ss --std p4-16 -o "$out/source.json" p4/bmv2/joint_v1.p4
    echo "P4 编译通过，开始隔离回放"
    sudo unshare --net -- /usr/bin/python3 -I -u scripts/check_joint_v1.py
) 2>&1 | tee records/experiment3_joint_v1.log
if ! grep -qF '(joint_v1.md)' records/experiment_index.md; then
    printf '\n- [实验三 · BMv2 计数、槽位与分类联动](joint_v1.md)\n' >> records/experiment_index.md
fi
