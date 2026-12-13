from pathlib import Path
import sys,csv,json,zipfile
run=Path(sys.argv[1])
rows=[]
def used(stage,name):
    obj=stage.get(name,stage.get(name.rstrip('s')))
    if isinstance(obj,dict):
        for field in ('used','nUsed','used_count'):
            if type(obj.get(field)) is int: return obj[field]
        for field in (name,'units',name.rstrip('s')+'_units',name.rstrip('s'),'rams' if name=='srams' else 'tcams'):
            if isinstance(obj.get(field),list): return len(obj[field])
    if isinstance(obj,list): return len(obj)
    return None
for name in 'shell planter fixed counter encoded direct'.split():
    d=run/name
    rc=int((d/'rc').read_text())
    ok=rc==0 and (d/'bin.sha256').stat().st_size>0
    status='PASS' if ok else 'TIMEOUT' if rc==124 else 'FAIL' if rc else 'NO_BINARY'
    nums=['NA']*4
    if ok:
        try:
            files=list(d.rglob('resources.json'))
            if len(files)!=1: raise ValueError(files)
            stages=json.loads(files[0].read_text())['resources']['mau']['mau_stages']
            if not stages: raise ValueError('no stages')
            if name=='planter':
                print('MAU keys',list(stages[0]))
                for k,v in stages[0].items():
                    if 'ram' in k.lower() or 'cam' in k.lower():
                        print(k,str(v)[:400])
            data=[(int(s['stage_number']),used(s,'srams'),used(s,'tcams')) for s in stages]
            if len(set(i for i,*_ in data))!=len(data): raise ValueError('duplicate stages')
            with (d/'memory.csv').open('w',newline='') as f:
                w=csv.writer(f,lineterminator='\n')
                w.writerow(['stage','sram_units','tcam_units'])
                w.writerows(data)
            for j in (1,2):
                if all(x[j]!=None for x in data): nums[j-1]=sum(x[j] for x in data)
            if 'NA' not in nums[:2]:
                active=[i for i,s,t in data if s or t]
                nums[2:]=[len(active),max(active,default=-1)]
        except (KeyError,TypeError,ValueError,IndexError) as e:
            print(name,'资源字段待核对',str(e)[:120])
    rows.append([name,status,rc,*nums])
cols=['module','status','rc','SRAM_units','TCAM_units','memory_stages','last_memory_stage_index']
with (run/'summary.csv').open('w',newline='') as f:
    w=csv.writer(f,lineterminator='\n')
    w.writerows([cols,*rows])
print((run/'summary.csv').read_text())
index=Path('records/experiment_index.md')
heading='### 实验三 · TNA v1 编译核查'
if not index.exists() or heading not in index.read_text():
    with index.open('a') as f:
        f.write('\n\n'+heading+'\n\n[实验范围与复现命令](tna_v1.md) · 各次结果见 `results/experiment3/tofino/tna_v1_*/summary.csv`。\n')
path=Path('experiment3_'+run.name+'_review.zip')
with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as z:
    for p in [*run.rglob('*'),*Path('p4/tofino/v1').glob('*'),*Path('scripts').glob('*tna_v1*'),Path('records/tna_v1.md')]:
        if p.is_file(): z.write(p)
with zipfile.ZipFile(path) as z:
    if z.testzip(): raise ValueError('zip integrity')
print('请回传',path.resolve())
if any(r[1]!='PASS' for r in rows):
    sys.exit('有编译项未通过，诊断已保留。')
