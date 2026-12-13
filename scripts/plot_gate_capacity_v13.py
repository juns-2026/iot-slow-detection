from pathlib import Path
import json,csv,statistics as st
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
root=Path('results/experiment3/tofino')
a,b,c,d=[root/x for x in ['tna_v10_MxxWo9','tna_v11_A9IAtR','tna_v12_TMg7gA','tna_v13_LYYjE3']]
out=root.parent/'gate_capacity_v13';out.mkdir(exist_ok=True)
def save(name,rows):
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
def read(p):
    with (p/'capacity.csv').open() as f:return list(csv.DictReader(f))
r=read(c);q=read(d)
assert [x for x in r if x['model'].endswith('1024')]==[x for x in q if x['model'].endswith('1024')]
r+= [x for x in q if not x['model'].endswith('1024')]
rows=[];tables=[];caps=[768,832,1024,1536,2048]
for n in caps:
 for mode in ('off','on'):
    name=mode+str(n)
    p=((a/'dir8192' if mode=='on' else b/'no8192') if n==768 else (c if n<=1024 else d)/name)
    assert int((p/'rc').read_text())==0
    t=json.loads((p/'pipe/context.json').read_text())['tables']
    depths=sorted(i['size'] for i in t if i['table_type']=='stateful')
    assert depths==[1]+[256]*3*(mode=='on')+[n]*8+[8192]*2
    s=json.loads((p/'pipe/logs/resources.json').read_text())['resources']['mau']['mau_stages']
    units=[sum(len(i[k][v]) for i in s) for k,v in [('rams','srams'),('tcams','tcams'),('map_rams','maprams')]]
    stages=set()
    for i in t:
        if i['table_type']!='match':continue
        ix=[x['stage_number'] for x in i['match_attributes'].get('stage_tables',[]) if x['stage_number']>=0]
        stages.update(ix)
        if i['name'].startswith('Classify.'):tables.append(dict(model=name,table=i['name'],capacity=i['size'],static_entries=len(i.get('static_entries',[])),stages='|'.join(map(str,ix))))
    for g,N in [('normal',3438),('background',779),('candidate',23516)]:
        z=[x for x in r if x['model']==name and x['group']==g]
        assert sorted(int(x['seed']) for x in z)==list(range(-1,10))
        for x in z:assert int(x['n'])==N and sum(int(x[k]) for k in ('alerts','gate_loss','full_loss','collision_loss'))==int(x['unlimited'])
        orig,=[x for x in z if x['seed']=='-1']
        z=[x for x in z if x['seed']!='-1']
        def avg(k):return st.mean(float(x[k]) for x in z)
        rates=[float(x['rate']) for x in z]
        rows.append(dict(mode=mode,slots=n,group=g,n=N,original_alerts=orig['alerts'],mean_pct=avg('rate'),min_pct=min(rates),max_pct=max(rates),gate_loss=avg('gate_loss'),full_loss=avg('full_loss'),collision_loss=avg('collision_loss'),classifier_miss=N-avg('unlimited'),SRAM=units[0],TCAM=units[1],MapRAM=units[2],match_stage_ids='|'.join(map(str,sorted(stages)))))
save('summary.csv',rows);save('table_details.csv',tables);save('per_seed.csv',r)
plt.rcParams.update({'font.size':9,'pdf.fonttype':42,'axes.spines.top':False,'axes.spines.right':False})
fig,ax=plt.subplots(1,3,figsize=(12,3.9),gridspec_kw={'width_ratios':[1.65,1,1.2]})
for m,color,lab,mark,dx in [('off','#24476d','Gate off','o',-.18),('on','#c55324','Gate on','x',.18)]:
    z=[x for x in rows if x['mode']==m and x['group']=='candidate']
    ax[0].plot(caps,[x['mean_pct'] for x in z],marker=mark,color=color,label=lab,ls='-' if dx<0 else '--',ms=6,mfc='white')
    ax[0].fill_between(caps,[x['min_pct'] for x in z],[x['max_pct'] for x in z],color=color,alpha=.13)
    y=[next(x['mean_pct'] for x in rows if x['mode']==m and x['group']==g and x['slots']==1536) for g in ['normal','background']]
    for i,vals in [(1,y),(2,[z[-1][k] for k in ['SRAM','TCAM','MapRAM']])]:
        bars=ax[i].bar([j+dx for j in range(len(vals))],vals,.35,color=color)
        ax[i].bar_label(bars,fmt='%.2f' if i==1 else '%d',padding=3)
ax[0].set_xticks(caps,caps,rotation=45);ax[0].set_xlabel('Flow slots');ax[0].set_ylim(60,100);ax[0].legend(frameon=False)
ax[1].set_xticks([0,1],['Normal','Background']);ax[1].set_ylim(0,2.8)
ax[2].set_xticks(range(3),['SRAM','TCAM','MapRAM']);ax[2].set_ylim(0,61)
for a,title in zip(ax,['A   SlowLoris candidate alerts (%)','B   Alerts at 1,536 slots (%)','C   Compiled memory units']):
    a.set_title(title,loc='left',fontsize=10,weight='bold');a.set_axisbelow(True);a.grid(axis='y',alpha=.2)
fig.subplots_adjust(bottom=.29,top=.87,wspace=.28,left=.045,right=.99)
fig.text(.045,.055,'8,192 directory entries  |  A–B: offline mean over 10 flow-ID permutations. Background labels are unverified.  |  C: same counts across all five tested capacities.',fontsize=8)
fig.savefig(out/'capacity.pdf');fig.savefig(out/'capacity.png',dpi=160)
print(out)
index=Path('records/experiment_index.md')
if index.exists() and 'gate_capacity_v13.md' not in index.read_text():
    with index.open('a') as f:f.write('\n\n### 实验三 · 固定目录下的容量对照\n\n[五档容量图、数据与复现说明](gate_capacity_v13.md)\n')
