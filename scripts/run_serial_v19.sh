#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=results/experiment3/bmv2/serial_v19
mkdir -p "$out" records
(
    python -u scripts/vectors_v19.py
    p4c-bm2-ss --std p4-16 -o "$out/source.json" p4/bmv2/serial_v19.p4
    echo "P4 编译通过，开始隔离回放"
    sudo unshare --net -- /usr/bin/python3 -I -u scripts/check_serial_v19.py
) 2>&1 | tee records/experiment3_serial_v19.log
if ! grep -qF '(serial_v19.md)' records/experiment_index.md; then
    printf '\n- [实验三 · BMv2 2048 槽位图与目录串行回放](serial_v19.md)\n' >> records/experiment_index.md
fi
