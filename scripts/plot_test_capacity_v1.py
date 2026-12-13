from pathlib import Path
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
d=Path('results/experiment3/test_capacity_v1')
plt.rcParams.update({'pdf.fonttype':42,'font.size':10,'axes.spines.right':False,'axes.spines.top':False,'axes.titlelocation':'left','axes.titleweight':'bold','axes.labelcolor':'#344456','text.color':'#162D44'})
a=pd.read_csv(d/'sweep.csv').query('slots>0')
z=pd.read_csv(d/'equal_budget.csv')
colors=['#32529B','#B5431A']
def finish(fig,n):
    fig.savefig(d/(n+'.pdf'),bbox_inches='tight')
    plt.close(fig)
def setup(ax,title,x,y):
    ax.set(title=title,xlabel=x,ylabel=y)
    ax.grid(axis='y',alpha=.2)
    ax.set_axisbelow(True)
fig,axes=plt.subplots(1,2,figsize=(10.8,4.1),layout='constrained')
for ax,(lo,hi) in zip(axes,[(0,1600),(1180,1480)]):
    for m,c,l in zip(['all','gate'],colors,['All requests','On demand']):
        g=a[(a.method==m)&(a.group=='candidate')]
        ax.plot(g.slots,g.pct,color=c,label=l,lw=2,linestyle='--' if m=='gate' else '-')
    ax.set_xlim(lo,hi)
    ax.set_ylim((0,103) if not lo else (94,100.4))
    setup(ax,'A   Full range' if not lo else 'B   Near saturation','Detailed flow slots','SlowLoris candidate alarm rate (%)')
    ax.legend(frameon=False,loc='lower right')
axes[1].axhline(99,color='gray',ls=':',lw=1)
for i,(x,y) in enumerate([(1429,99.9022),(1422,99.7619)]):
    axes[1].scatter(x,y,c=colors[i],s=28,zorder=3)
    axes[1].annotate(f'{x:,} slots',(x,y),xytext=(1320+i*55,97.9-i*.9),color=colors[i],arrowprops=dict(arrowstyle='-',color=colors[i]))
finish(fig,'capacity')
fig,axes=plt.subplots(1,3,figsize=(12,4),layout='constrained')
for ax,group,title,ylabel in zip(axes,['candidate','normal','background'],['A   SlowLoris candidates','B   Normal traffic','C   Background candidates'],['Alarm rate (%)','False alarm rate (%)','Alarm rate (%)']):
    g=z[z.group==group].sort_values('bytes')
    assert len(g)==100
    setup(ax,title,'Logical storage (KiB)',ylabel)
    ax.axvline(39,ls=':',lw=1,color='#666')
    for i,m in enumerate(['all','gate']):
        ax.plot(g.bytes/1024,g['pct_'+m],color=colors[i],label=['All requests','On demand'][i],lw=2)
        y=g.loc[g.bytes==39936,'pct_'+m].item()
        ax.scatter(39,y,c=colors[i],s=28,zorder=3)
        ax.annotate(f'{y:.2f}%',(39,y),xytext=((-49,8) if i==0 else (6,-15)),textcoords='offset points',color=colors[i],weight='bold')
    ax.set_ylim(0,[105,1.35,2.95][list(axes).index(ax)])
    ax.legend(frameon=False,loc='lower right',fontsize=9)
finish(fig,'budget')
h=pd.read_csv(d/'loss_minute.csv').query('segment==1')
h.index=pd.to_datetime(h.minute)
h=h.reindex(pd.date_range('2022-11-03 20:50',periods=35,freq='min',tz='UTC'),fill_value=0)
k=pd.read_csv(d/'loss_src_ip.csv').groupby('src_ip').sum(numeric_only=True).sort_values('gate768_full')
fig,ax=plt.subplots(1,2,figsize=(11,4),width_ratios=[1.6,1],layout='constrained')
for i,m in enumerate(['all832','gate768']):
    ax[0].bar([j+.4*i for j in range(35)],h[m+'_full'],width=.4,color=colors[i],label=['All requests','On demand'][i])
    ax[1].barh([j-.38*i for j in range(7)],k[m+'_full'],height=.38,color=colors[i])
ax[0].set_xticks(range(0,35,5),[x.strftime('%H:%M') for x in h.index[::5]])
ax[1].set_yticks([j-.19 for j in range(7)],['.'+x.split('.')[-1] for x in k.index])
ax[0].legend(frameon=False)
setup(ax[0],'A   First test period','Start minute (UTC, 3 Nov 2022)','Alarms lost to full slots')
setup(ax[1],'B   Both test periods','Alarms lost to full slots','Source IP suffix')
finish(fig,'loss')
