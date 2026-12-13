"""Run from project root. Only the original frozen single-flow predictions are scored."""
import numpy as np
import pandas as pd
from replay_slots import DATA,KEY,NS,FEATURES,simulate,with_counts,DecisionTreeClassifier
from slot_test_v1 import decision
if not __debug__: raise RuntimeError('Run with assertions enabled')
d=DATA/'slot_test_v1'
out=DATA/'test_capacity_v1'
out.mkdir(exist_ok=True)
read=lambda n:pd.read_csv(d/n)
p=read('predictions.csv.gz')
e=read('slot_test_events.csv.gz')
occ=read('occupancy.csv')
plan=pd.read_csv('records/pcap_time_split_draft.csv')
assert len(e)==30606 and len(p)==27733
assert p.groupby('group').size().to_dict()==dict(normal=3438,candidate=23516,background=779)
train=pd.concat(pd.read_csv(DATA/'paired'/f'{x}_paired.csv') for x in ['BenignTraffic','DDoS-SlowLoris'])
fit=train[train.role=='fit']
assert len(fit)==88666
tree=DecisionTreeClassifier(max_depth=5,class_weight='balanced',random_state=42).fit(fit[FEATURES],fit.label)
assert np.array_equal(tree.predict(p[FEATURES]),p.unlimited)
print('Frozen predictions verified:',len(p),flush=True)
rows=[]; loads=[]; checked=0
caps=sorted(set(range(16,1601,16))|{0,1422,1429,1043,1062,1486,1358,1365,1493,2048})
for (name,seg),ev in e.groupby(['source_pcap','segment']):
    r=plan[(plan.source_pcap==name)&(plan.split=='test')].sort_values('start_utc_inclusive').iloc[seg-1]
    start,end=[pd.Timestamp(x).value for x in [r.start_utc_inclusive,r.end_utc_exclusive]]
    x=p[(p.group.eq('normal')==name.startswith('Benign'))&(p.segment==seg)].reset_index(drop=True)
    keys={tuple(k):(i,t,w) for i,(*k,t,w) in enumerate(x[KEY+['first_ns','decision_ns']].itertuples(index=False,name=None))}
    assert len(keys)==len(x) and ev.timestamp_ns.is_monotonic_increasing
    events=[]
    for t,*k in ev[['timestamp_ns']+KEY].itertuples(index=False,name=None):
        assert start<=t<end
        w=decision(t,start)
        i,t0,w0=keys.pop(tuple(k),(-1,t,w))
        assert (t,w)==(t0,w0)
        events.append((t,tuple(k),w,i))
    assert not keys
    alarms=x.unlimited.to_numpy(bool)
    for method,size,gate,limit,refs in [('all',0,1,832,['unlimited','all832']),('gate',256,2,768,['gate_unlimited','gate768'])]:
        stream,repl=with_counts(events,size)
        for cap in caps:
            m,s=simulate(stream,start,end,gate,cap,len(x))
            hits=(s==0)&alarms
            if cap in [0,limit]:
                ref=refs[int(cap>0)]
                assert np.array_equal(x[ref],hits) and np.array_equal(x[ref+'_status'],s)
                old,=occ[(occ.pcap==name)&(occ.segment==seg)&(occ.method==ref)].itertuples()
                assert old.events==len(events) and old.replacements==repl
                assert all(getattr(old,k)==v for k,v in m.items())
                checked+=1
            mem=48*cap+12*size if cap else -1
            loads.append(dict(pcap=name,segment=seg,method=method,slots=cap,bytes=mem,**m))
            for group,idx in x.groupby('group').indices.items():
                a,b,c=np.bincount(s[idx][alarms[idx]],minlength=3)
                assert a+b+c==alarms[idx].sum()
                rows.append([group,seg,method,cap,mem,len(idx),a,b,c])
        print(name,seg,method,'OK',flush=True)
assert checked==12
save=lambda a,n:a.to_csv(out/(n+'.csv'),index=False,lineterminator='\n')
save(pd.DataFrame(loads),'occupancy')
t=pd.DataFrame(rows,columns='group segment method slots bytes n alerts lost_gate lost_full'.split())
t['pct']=100*t.alerts/t.n
save(t,'by_segment')
g=t.groupby(['group','method','slots','bytes'],as_index=False)[['n','alerts','lost_gate','lost_full']].sum()
g['pct']=100*g.alerts/g.n
save(g,'sweep')
a=g[g.slots>0]
same=a[a.method=='all'].merge(a[a.method=='gate'],on=['group','bytes'],suffixes=('_all','_gate'),validate='one_to_one')
same['delta_pp']=same.pct_gate-same.pct_all
save(same,'equal_budget')
q=a[a.group=='candidate']
res=[]
for level in [90,95,98,99,99.5,99.7,99.8,99.9]:
    for m in ['all','gate']:
        y=q[(q.method==m)&(q.pct>=level)].sort_values('slots')
        res.append([level,m,*([int(y.iloc[0].slots),int(y.iloc[0].bytes),y.iloc[0].pct] if len(y) else [None]*3)])
b=pd.DataFrame(res,columns=['target_pct','method','first_grid_slots','bytes','pct'])
save(b,'target_grid')
print(b.to_string(index=False))
f=p[p.group=='candidate'].copy()
f['minute']=pd.to_datetime(f.first_ns,unit='ns',utc=True).dt.floor('min')
f['target']=f.dst_ip+':'+f.dst_port.astype(str)
f['only_all']=(f.all832>f.gate768).astype(int)
f['only_gate']=(f.all832<f.gate768).astype(int)
for m in ['all832','gate768']:
    f[m+'_full']=((f[m+'_status']==2)&(f.unlimited==1)).astype(int)
f['gate_loss']=f.unlimited-f.gate_unlimited
for k in ['src_ip','target','minute']:
    h=f.groupby(['segment',k]).agg(n=('unlimited','size'),**{col:(col,'sum') for col in ['unlimited','all832','gate768','all832_full','gate768_full','gate_loss','only_all','only_gate']}).reset_index()
    h['full_pct']=100*h.gate768_full/h.n
    assert h.gate768_full.sum()==7313 and h.all832_full.sum()==6276
    save(h,'loss_'+k)
print('12 occupancy and prediction checks passed')
