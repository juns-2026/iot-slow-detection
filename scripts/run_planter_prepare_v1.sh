#!/usr/bin/env bash
set -eo pipefail
cd "$(dirname "$0")/.."
repo=/home/p4/experiments/Planter
rev=71acff576584502c45520eee3cb394f2f37e4171
git -C "$repo" rev-parse HEAD
test "$(git -C "$repo" rev-parse HEAD)" = "$rev"
python -u scripts/prepare_planter_v1.py 2>&1 | tee records/planter_prepare_v1.log
python - <<'PY'
import json
from pathlib import Path
d=Path('results/experiment3/bmv2/planter_prepare_v1')
assert json.loads((d/'edges.json').read_text())==json.loads(Path('records/planter_edges_reference_v1.json').read_text()), 'thresholds changed'
print('原树阈值一致')
PY
paths=(LICENSE Planter.py src/models/DT src/architectures/v1model src/targets/bmv2)
if git -C "$repo" cat-file -e "$rev:src/functions" 2>/dev/null; then paths+=(src/functions); fi
git -C "$repo" archive --format=zip "$rev" "${paths[@]}" > planter_dt_interface_v1.zip
unzip -tq planter_dt_interface_v1.zip
ls -lh "$PWD/planter_dt_interface_v1.zip"
