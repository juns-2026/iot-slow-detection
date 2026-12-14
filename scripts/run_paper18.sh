#!/usr/bin/env bash
set -eo pipefail
cd "$(dirname "$0")/.."
mkdir -p results/paper_v18 records
(
python -u scripts/freeze18.py
python -u scripts/paper_a18.py
python -u scripts/paper_b18.py
python -u scripts/compare18.py
) 2>&1 | tee records/paper_v18.log
python - <<'PY'
from pathlib import Path
import zipfile,hashlib
o=Path('results/paper_v18')
index=Path('records/experiment_index.md')
if '(paper_v18.md)' not in index.read_text():
 with index.open('a') as f:f.write('\n- [论文冻结版本、混淆矩阵与共同样本对照](paper_v18.md)\n')
files=[o/(n+'.csv') for n in ['frozen','A_matrix','history_matrix','confusion_focus','coverage','three_way']]
files += [Path('records/paper_v18.log'),Path('records/paper_v18.md')]
src=[Path('scripts')/x for x in ['freeze18.py','paper_a18.py','paper_b18.py','compare18.py','replay_tna_v18.py','train_baseline_a.py','run_experiment3_source_comparison.py','score_horuseye_two_feature.py','extract_horuseye_bursts_batch.py']]
(o/'sha256.txt').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+str(p)+'\n' for p in files+src))
with zipfile.ZipFile('paper_v18_review.zip','w',zipfile.ZIP_DEFLATED) as z:
 for p in files+[o/'sha256.txt']:z.write(p)
print('请回传 paper_v18_review.zip')
PY
