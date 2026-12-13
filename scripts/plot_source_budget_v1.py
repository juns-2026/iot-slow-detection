from pathlib import Path
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
out=Path('results/experiment3/source_budget_v1')
t=pd.read_csv(out/'sweep.csv')
g=t[(t.gate<=2)&(t.capacity>0)]
assert g.logical_bytes.eq(39936).all()
fig,axes=plt.subplots(1,3,figsize=(12,4.6),layout='constrained')
for ax,(p,r,title) in zip(axes,[('Benign','validation','Normal false alarms (%)'),('DDoS','validation','Candidate alarms (%)'),('DDoS','fit','Candidate alarms (%)')]):
    a=g[g.pcap.str.startswith(p)&(g.role==r)]
    base=a[a.gate==1].rate.item()*100
    ax.axhline(base,color='#B44E2B',linestyle='--',linewidth=1.3,label='All requests')
    for i,(sz,q) in enumerate(a[a.gate==2].groupby('source_slots')):
        y=q.sort_values('shift').rate.to_numpy()*100
        ax.vlines(i,y.min(),y.max(),color='#7595a0',linewidth=2)
        ax.scatter(i+np.linspace(-.11,.11,8),y,s=19,color='#60859c',alpha=.65,label='CRC slices' if i==0 else None)
        ax.scatter(i,y[0],color='#006250',marker='D',s=36,zorder=4,label='Original slice' if i==0 else None)
    ax.set_xticks(range(5),['16','32','64','128','256'])
    ax.set_xlabel('Source entries')
    ax.set_title(('Validation' if r=='validation' else 'Fit · load only')+'\n'+title,fontsize=11)
    ax.grid(axis='y',alpha=.2)
    ax.spines[['right','top']].set_visible(False)
    ax.margins(y=.13)
axes[0].legend(frameon=False,fontsize=8,loc='center right')
fig.suptitle('39 KiB logical budget  /  threshold 2  /  eight CRC32 bit slices',fontsize=14)
fig.savefig(out/'sensitivity.pdf')
