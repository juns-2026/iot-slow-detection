#!/usr/bin/env bash
set -eo pipefail
cd "$(dirname "$0")/.."
(
python -u scripts/effect18.py
python -u scripts/check_scope18.py
) 2>&1 | tee records/scope18.log
python - <<'PY'
from pathlib import Path
import zipfile
o=Path('results/paper_v18/scope')
files=[o/(x+'.csv') for x in ['scope','B_bursts','A_paths','window','effects']]
with zipfile.ZipFile('scope18_review.zip','w',zipfile.ZIP_DEFLATED) as z:
 for f in files+[Path('records/scope18.md'),Path('records/scope18.log')]:z.write(f)
idx=Path('records/experiment_index.md')
if '(scope18.md)' not in idx.read_text():
 with idx.open('a') as f:f.write('\n- [冻结 V18 的样本覆盖、观察时间与准入消融](scope18.md)\n')
print('请回传 scope18_review.zip')
PY
