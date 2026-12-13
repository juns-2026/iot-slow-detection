from pathlib import Path
import sys,csv,json,zipfile
run=Path(sys.argv[1])
def report(root,names,dest):
    rows=[]
    for name in names.split():
        d=root/name
        rc=int((d/'rc').read_text())
        ok=rc==0 and (d/'bin.sha256').stat().st_size>0
        status='PASS' if ok else 'TIMEOUT' if rc==124 else 'FAIL'
        nums=['NA']*4
        if ok:
            try:
                p,=d.rglob('resources.json')
                stages=json.loads(p.read_text())['resources']['mau']['mau_stages']
                if not stages:raise ValueError('empty')
                data=[]
                for s in stages:
                    data.append([s['stage_number'],len(s['rams']['srams']),len(s['tcams']['tcams']),len(s['map_rams']['maprams'])])
                if len(set(x[0] for x in data))!=len(data):raise ValueError('duplicate')
                nums=[sum(x[j] for x in data) for j in (1,2,3)]+['|'.join(str(i) for i,a,b,c in data if a+b+c) or '-']
                with (dest.parent/(name+'_stages.csv')).open('w',newline='') as f:
                    w=csv.writer(f,lineterminator='\n')
                    w.writerow(['stage','SRAM','TCAM','MapRAM'])
                    w.writerows(data)
            except (ValueError,KeyError,TypeError) as e: print(name,e)
        rows.append([name,status,rc,*nums])
    with dest.open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(['module','status','rc','SRAM_units','TCAM_units','MapRAM_units','memory_stage_indices'])
        w.writerows(rows)
    print(dest.read_text())
    return rows
prior=run.parent/'tna_v10_MxxWo9'
if prior.is_dir():report(prior,'dir8192 dir16384',run/'previous_v10.csv')
report(run.parent/'tna_v11_A9IAtR','no8192 no16384',run/'previous_v11.csv')
if '--old' in sys.argv:sys.exit()
rows=report(run,' '.join(n for n in ['off832','on832','off1024','on1024'] if (run/n/'rc').exists()),run/'summary.csv')
index=Path('records/experiment_index.md')
heading='### 实验三 · TNA v12'
if not index.exists() or heading not in index.read_text():
    with index.open('a') as f:f.write('\n\n'+heading+'\n\n[8192 目录下的槽数与准入对照](tna_v12.md) · 结果见 `results/experiment3/tofino/tna_v12_*/summary.csv`。\n')
path=Path('experiment3_'+run.name+'_review.zip')
with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as z:
    for p in [*run.rglob('*'),*Path('p4/tofino/v12').glob('*'),*Path('scripts').glob('*tna_v12.*'),Path('records/tna_v12.md')]:
        if p.is_file():z.write(p)
with zipfile.ZipFile(path) as z:
    if z.testzip():raise ValueError('zip integrity')
print('请回传',path.resolve())
if len(rows)!=4 or any(r[1]!='PASS' for r in rows):sys.exit('有未通过项，已保存诊断')
