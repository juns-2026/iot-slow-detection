#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=results/experiment3/bmv2/planter_v1
mkdir -p "$out" records
(
    python -u scripts/map_planter_v1.py
    p4c-bm2-ss --std p4-16 -o "$out/source.json" p4/bmv2/planter_v1.p4
    echo "P4 编译通过，开始隔离回放"
    sudo unshare --net -- /usr/bin/python3 -I -u scripts/check_planter_v1.py
) 2>&1 | tee records/experiment3_planter_v1.log
if ! grep -qF '(planter_v1.md)' records/experiment_index.md; then
    printf '\n- [实验三 · BMv2 Planter 分类表验证](planter_v1.md)\n' >> records/experiment_index.md
fi
