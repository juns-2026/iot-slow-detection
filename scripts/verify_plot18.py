from pathlib import Path
import pandas as pd,numpy as np,matplotlib.pyplot as plt
from matplotlib.font_manager import FontProperties
p=Path('results/paper_v18')
def read(n):return pd.read_csv(p/(n+'.csv'))
s=read('scope/scope').set_index(['group','scope','model'])
t=read('three_way').set_index(['group','model'])
c=read('coverage').set_index('group')
w=read('scope/window').set_index('group')
e=read('scope/effects').set_index('group')
for g in c.index:
 for m in ('A','B','V18'):
  x=s.loc[g,'common',m];r=t.loc[g,m]
  assert x.observed==c.loc[g,'common']==r.n and np.isclose(x.alarms,r.mean_alerts) and np.isclose(r.pct,x.alarms*100/r.n)
  if m!='V18':
   for k in ('observed','alarms'):
    assert s.loc[(g,'all',m),k]==sum(s.loc[(g,h,m),k] for h in ['common','udp','tcp_excluded'] if (g,h,m) in s.index)
 assert w.loc[g,'A']==t.loc[(g,'A'),'mean_alerts'] and w.loc[g,'binary_fixed']==e.loc[g,'binary_fixed']
 assert np.isclose(e.loc[g,'p4_on'],t.loc[(g,'V18'),'mean_alerts'])
 assert np.isclose((e.loc[g,'p4_on']-e.loc[g,'n4_off'])*100/e.loc[g,'n'],e.loc[g,'delta_pp'])
for m,f in [('A','A_paths'),('B','B_bursts')]:
 z=read('scope/'+f)
 if m=='A':z['alarms']=z.n*(z.predicted!='BENIGN')
 for (g,h),q in z.groupby(['group','scope']):
  a=s.loc[g,{'UDP':'udp','common':'common','other_TCP':'tcp_excluded'}[h],m]
  assert q.n.sum()==a.observed and q.alarms.sum()==a.alarms
print('PASS 3 groups, 9 rates, strata, paths, bursts, windows and paired differences')
font=FontProperties(fname='/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc')
def txt(x,y,v,size=12,col='#16354d',ha='left'):
 fig.text(x,y,v,fontproperties=font,fontsize=size,color=col,ha=ha,va='center')
fig=plt.figure(figsize=(12,7))
txt(.045,.93,'同一批可观测 TCP 流上的告警表现',23)
txt(.045,.855,'按原测试时间段及方向五元组取交集  ·  横条表示告警比例，统一刻度 0–100%',13)
for j,(g,name) in enumerate(zip(['normal','background','candidate'],['正常流误报率','背景候选告警率','SlowLoris 候选告警率'])):
 x=.045+j*.32
 txt(x,.751,name,16)
 txt(x,.69,f"共同样本 {c.loc[g,'common']:,} / {c.loc[g,'A_all']:,}  ({c.loc[g,'common_pct']:.2f}%)",11)
 for k,(m,color) in enumerate(zip(['A','B','V18'],['#4d6481','#9b6a36','#007b71'])):
  y=.594-.09*k
  v=t.loc[(g,m),'pct']
  txt(x,y,m,13,color)
  ax=fig.add_axes([x+.046,y-.014,.148,.028]);ax.set_xlim(0,100);ax.set_ylim(0,1);ax.axis('off')
  ax.axvspan(0,100,color='#eaf0f4');ax.axvspan(0,v,color=color,lw=0)
  txt(x+.287,y,f'{v:.3f}%',12,color,'right')
txt(.045,.29,'单独考察按源准入的作用',16)
txt(.045,.222,'保持分类器、2,048 个流槽和 4,096 组双路目录一致。开启准入后，正常误报从 36 条降至 10 条，背景告警从 19 条降至 12 条。',11.5)
txt(.045,.16,'SlowLoris 候选告警率从 99.705% 降至 99.570%。V18 为 10 次编号映射的均值，背景候选未经逐流正常性确认。',11.5)
txt(.045,.08,'A 为单流决策树。B 为简化 HorusEye，任一关联突发告警即计流告警。未观测流不参与比较，结果仅适用于共同子集。',11,'#546879')
fig.savefig(p/'three_way.png',dpi=180)
fig=plt.figure(figsize=(13,6.5))
txt(.04,.93,'加入按源历史特征前后的六分类混淆矩阵',22)
txt(.04,.85,'行是真实类别，列是预测类别。数字为流数，颜色深浅表示行内占比。每个模型测试 477,927 条流。',12)
for i,(name,title) in enumerate([('A','原始 A 线'),('history','A 线加入四个按源历史特征')]):
 x=read(name+'_matrix').set_index('true_label')
 assert list(x.index)==list(x.columns) and x.values.sum()==477927
 v=x.values;z=v/v.sum(1)[:,None]
 ax=fig.add_axes([.102+i*.486,.22,.369,.52]);ax.imshow(z,cmap='Blues',aspect='auto',vmin=0,vmax=1)
 labs=['正常','SYN','UDP','慢速','暴破','扫描']
 ax.set_xticks(range(6),labs,fontproperties=font);ax.set_yticks(range(6),labs,fontproperties=font)
 ax.tick_params(length=0,pad=7)
 for a,b in np.ndindex(6,6):ax.text(b,a,f'{v[a,b]:,}',ha='center',va='center',fontsize=10,color='white' if z[a,b]>.55 else '#16354d')
 txt(.102+i*.486,.785,title,14)
txt(.04,.097,'SYN 洪泛判成扫描的数量从 302 条降至 9 条，但仍有 327,680 条判为 SlowLoris。此项为六分类消融，与 V18 二元告警分开评价。',12)
fig.savefig(p/'matrices.png',dpi=180)
