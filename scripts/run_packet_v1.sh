#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=results/experiment3/bmv2/packet_v1
mkdir -p "$out" records
(
    p4c-bm2-ss --std p4-16 -o "$out/source.json" p4/bmv2/packet_v1.p4
    echo '编译通过'
    sudo unshare --net -- "$(command -v python)" -I -u scripts/check_packet_v1.py --links
    python -u scripts/packet_vectors_v1.py
    sudo unshare --net -- "$(command -v python)" -I -u scripts/check_packet_v1.py
) 2>&1 | tee records/experiment3_packet_v1.log
if ! grep -qF '(packet_v1.md)' records/experiment_index.md; then
    printf '\n- [实验三 · Mininet 逐包基础头回放](packet_v1.md)\n' >> records/experiment_index.md
fi
