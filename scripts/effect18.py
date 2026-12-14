from pathlib import Path
import pandas as pd
D=Path('results/experiment3')
O=Path('results/paper_v18/scope')
O.mkdir(parents=True,exist_ok=True)
votes=pd.read_csv(D/'score_v15_7d0kkzo9/votes.csv.gz')
ref=pd.read_csv(D/'budget_v18/per_seed.csv')
p=pd.read_csv(D/'slot_test_v1/predictions.csv.gz')
p['case']=p.segment.where(p.group=='normal',p.segment+1)
keys=['src_ip','src_port','dst_ip','dst_port']
ev=pd.read_csv(D/'slot_test_v1/slot_test_events.csv.gz')
ev['case']=ev.segment.where(ev.source_pcap=='BenignTraffic.pcap',ev.segment+1)
ids=ev.drop_duplicates(['case']+keys).copy()
ids['fid']=ids.groupby('case').cumcount()
p=p.merge(ids[['case','fid']+keys],on=['case']+keys,validate='1:1')
for policy in ['fixed','both']:
 v=votes[votes.policy==policy]
 p=p.merge(v[['case','fid','group','vote','early']].rename(columns={'vote':policy,'early':policy+'_early'}),on=['case','fid','group'],validate='1:1')
if len(p)!=27733 or not p.fixed.eq(p.unlimited).all():raise ValueError('votes')
rows=[]
for g,y in p.groupby('group'):
 z=ref[(ref.group==g)&(ref.policy=='both')&(ref.seed>=0)]
 t=z.pivot(index='seed',columns='module',values='alerts')
 if t.index.tolist()!=list(range(10)):raise ValueError('seeds')
 a=t.p4-t.n4
 rows.append([g,len(y),y.fixed.sum(),y.both.sum(),y.both_early.sum(),t.n4.mean(),t.p4.mean(),a.mean(),a.min(),a.max(),100*a.mean()/len(y)])
r=pd.DataFrame(rows,columns='group n binary_fixed binary_early early_observed n4_off p4_on delta min_delta max_delta delta_pp'.split())
print(r.round(5).to_string(index=False));r.to_csv(O/'effects.csv',index=False)
