import sys,csv,json,statistics,itertools
from pathlib import Path
run=Path(sys.argv[1])
def read(path):
    with path.open() as f:return list(csv.DictReader(f))
samples=read(run/'sensitivity.csv')
rows=[]
for depth in (2048,4096,8192,16384,32768):
    src=run.parent/'tna_v8_wkO0ip' if depth==32768 else run.parent/'tna_v9_1RdqPY' if depth<8192 else run
    module='admit_stats' if depth==32768 else f'dir{depth}'
    if not (src/'summary.csv').exists():continue
    hit=[r for r in read(src/'summary.csv') if r['module']==module and r['status']=='PASS']
    if not hit:continue
    d=src/module
    ts=json.loads((d/'pipe/context.json').read_text())['tables']
    regs=[t for t in ts if t['table_type']=='stateful' and 'fifo_dir_' in t['name']]
    if [t['size'] for t in regs]!=[depth]*2:raise ValueError('directory depth')
    if depth<32768:
        t,=[t for t in ts if t['name']=='Classify.choose_slot']
        acts={a['handle']:a['name'].split('.')[-1] for a in t['actions']}
        mapping={tuple(int(k['value'],16) for k in e['match_key_fields_values']):acts[e['action_handle']] for e in t['static_entries']}
        if mapping!={(a,g,b,m):'reuse_active' if a and m else 'deny_gate' if not g else 'deny_full' if b else 'deny_collision' if a else 'use_head' for a,g,b,m in itertools.product(range(2),repeat=4)}:raise ValueError('LUT')
    stages=json.loads((d/'pipe/logs/resources.json').read_text())['resources']['mau']['mau_stages']
    mem=[sum(len(s[a][b]) for s in stages) for a,b in [('rams','srams'),('tcams','tcams'),('map_rams','maprams')]]
    if mem!=[int(hit[0][k+'_units']) for k in ('SRAM','TCAM','MapRAM')]:raise ValueError('memory report')
    for group in ('candidate','normal','background'):
        sub={int(r['mapping']):r for r in samples if int(r['depth'])==depth and r['group']==group}
        n=int(sub[-1]['n'])
        pct=[100*int(sub[i]['alarms'])/n for i in range(10)]
        rows.append([depth,depth*6/1024,*mem,group,n,int(sub[-1]['alarms']),min(pct),statistics.mean(pct),max(pct)])
with (run/'directory_summary.csv').open('w',newline='') as f:
    w=csv.writer(f,lineterminator='\n')
    w.writerow('depth directory_KiB SRAM TCAM MapRAM group n original_alarms min_pct mean_pct max_pct'.split())
    w.writerows(rows)
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
fig,(a,b)=plt.subplots(2,1,figsize=(8.4,6.4),sharex=True)
data=[r for r in rows if r[5]=='candidate']
for i,(depth,k,s,t,m,g,n,orig,lo,mean,hi) in enumerate(data):
    print(depth,'SRAM',s,'MapRAM',m,'candidate mean %.3f%%'%mean)
    a.bar(i-.17,s,.33,color='#185577',label='SRAM' if not i else None)
    a.bar(i+.17,m,.33,color='#4ca69c',label='MapRAM' if not i else None)
    for x,y in ((i-.17,s),(i+.17,m)):a.text(x,y+1,str(y),ha='center',fontsize=10)
    b.errorbar(i,mean,yerr=[[mean-lo],[hi-mean]],fmt='o',capsize=5,color='#185577',label='Shuffled ID mean and range' if not i else None)
    b.scatter(i,100*orig/n,marker='D',s=33,facecolors='none',edgecolors='#cc5813',zorder=4,label='First-seen IDs' if not i else None)
    b.text(i,lo-.19,f'{mean:.2f}%',va='top',ha='center',color='#185577')
for ax in [a,b]:
    ax.spines[['top','right']].set_visible(False)
    ax.set_axisbelow(True);ax.grid(axis='y',alpha=.2)
a.legend(ncol=2,loc='upper left',frameon=False)
a.set_ylim(0,78);a.set_ylabel('Compiler memory units')
b.set_ylim(64,69.4);b.set_ylabel('Candidate alarm rate (%)')
b.set_xticks(range(len(data)),[f'{r[0]:,}' for r in data]);b.set_xlabel('Directory entries (768 flow slots)')
b.legend(loc='lower right',frameon=False,fontsize=9)
fig.suptitle('Directory capacity and SlowLoris candidate alarms',fontweight='bold',fontsize=15)
fig.text(.1,.035,'Top: Tofino compiler allocation. Bottom: offline replay of 23,516 candidates, 10 ID permutations.\nRanges show observed extrema. Dynamic classifier tables were not populated on hardware.',fontsize=9)
fig.tight_layout(rect=[0,.09,1,.96])
fig.savefig(run/'directory_tradeoff.pdf')
