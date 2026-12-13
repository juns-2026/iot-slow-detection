#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
repo=juns-2026/iot-slow-detection
[[ $(git branch --show-current) == main && $(git rev-parse --show-toplevel) == "$PWD" ]] || { echo '请核对仓库和分支'; exit 1; }
url=$(git remote get-url --push --all origin)
case "$url" in
  "https://github.com/$repo.git"|"https://github.com/$repo"|"git@github.com:$repo.git") ;;
  *) echo 'origin 推送地址与项目不符'; exit 1;;
esac
git fetch origin main
git merge-base --is-ancestor FETCH_HEAD HEAD || { echo '远端有本地未包含的提交，已停止，未覆盖远端'; exit 1; }
git log --oneline FETCH_HEAD..HEAD
python scripts/plot_gate_capacity_v13.py
python - <<'PY'
from pathlib import Path
import re,subprocess
required=['records/experiment_index.md','records/gate_capacity_v13.md','scripts/plot_gate_capacity_v13.py','scripts/slot_test_v1.py','scripts/experiment3_ablation.py','p4/bmv2/packet_v1.p4','p4/tofino/v13/on1536.p4','results/experiment3/slot_test_v1/summary.csv','results/experiment3/gate_capacity_v13/capacity.pdf','results/experiment3/gate_capacity_v13/summary.csv']
files=set()
for folder in ['scripts','records','p4','results','paper','.']:
    root=Path(folder)
    for p in (root.glob('*') if folder=='.' else root.rglob('*')):
        if p.is_symlink() or not p.is_file() or any(k.startswith('.') or k=='__pycache__' for k in p.parts):continue
        if folder=='.' and not p.name.startswith(('README','LICENSE','requirements','environment','Makefile')):continue
        if folder=='results' and set(p.parts)&{'batch','pilot'}:continue
        if p.suffix.lower() not in {'.md','.py','.sh','.p4','.csv','.pdf','.png','.svg','.txt','.log','.yaml','.yml','.toml','.json','.ipynb'} and not p.name.endswith('.csv.gz') and p.name not in {'Makefile','LICENSE','rc','bin.sha256'}:continue
        if p.suffix=='.json' and folder=='results' and p.name not in {'context.json','resources.json','summary.json','metrics.json'}:continue
        if p.stat().st_size>25*1024**2 or re.search(r'credential|password|token|secret|private_key',p.name,re.I):
            print('本次排除',p);continue
        if p.suffix not in {'.pdf','.png','.gz'} and re.search(rb'-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|https://[^/\s]+@github\.com',p.read_bytes()):
            raise SystemExit(f'疑似含凭据，停止 {p}')
        files.add(str(p))
for p in required:
    if p not in files or not Path(p).stat().st_size:raise SystemExit('关键文件缺失或为空 '+p)
def paths(*args):
    return set(subprocess.check_output(['git',*args,'-z']).decode().split(chr(0)))-{''}
staged=paths('diff','--cached','--name-only','--no-renames')
if staged-files or staged & paths('diff','--name-only'):raise SystemExit('存在清单外暂存或暂存后又修改的文件，请检查 git status -sb')
ignored=subprocess.run(['git','check-ignore','-z','--stdin'],input=b''.join(p.encode()+bytes(1) for p in files),stdout=subprocess.PIPE)
if ignored.returncode not in (0,1):raise SystemExit('检查忽略规则失败')
skip=set(ignored.stdout.decode().split(chr(0)))-{''}
if skip:print('遵守 Git 忽略规则，跳过',len(skip),'个文件')
if set(required)&skip:raise SystemExit('关键文件被忽略 '+str(set(required)&skip))
subprocess.run(['git','--literal-pathspecs','add','--pathspec-from-file=-','--pathspec-file-nul'],input=b''.join(p.encode()+bytes(1) for p in sorted(files-skip)),check=True)
PY
git diff --cached --stat --stat-count=20
git diff --cached --name-only > .git/experiment3_v13_files.txt
echo '本次文件清单见 .git/experiment3_v13_files.txt'
git diff --cached --quiet || git commit -m '整理实验三按源准入、BMv2 回放、Tofino 资源和容量对照至 V13'
sha=$(git rev-parse HEAD)
git push origin HEAD:refs/heads/main
remote=$(git ls-remote --exit-code origin refs/heads/main | cut -f1)
[[ "$sha" == "$remote" ]] || { echo '远端提交号未匹配'; exit 1; }
echo "远端已核对 $sha"
for f in records/experiment_index.md records/gate_capacity_v13.md results/experiment3/gate_capacity_v13/{capacity.pdf,summary.csv,table_details.csv} scripts/{slot_test_v1,plot_gate_capacity_v13}.py p4/bmv2/packet_v1.p4 p4/tofino/v13/on1536.p4; do
    git cat-file -e "$sha:$f" && echo "https://github.com/$repo/blob/$sha/$f"
done
git status -sb | head -40 || true
