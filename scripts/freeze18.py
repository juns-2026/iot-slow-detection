from pathlib import Path
import pandas as pd, random, csv,gzip,hashlib
D=Path('results/experiment3')
O=Path('results/paper_v18')
O.mkdir(exist_ok=True)
def require(ok,msg):
 if not ok:raise ValueError(msg)
def prefix(file,marker):
 path=Path('scripts')/file
 s=path.read_text()
 require(s.count(marker)==1,marker)
 ns={'__file__':str(path.resolve()),'__name__':'__main__'}
 exec(compile(s.split(marker)[0],str(path),'exec'),ns)
 return ns
def freeze():
 ns=prefix('replay_tna_v18.py','\nrows=[]')
 plan=pd.read_csv('records/horuseye_evaluation_plan.csv').iloc[1:4]
 events=pd.read_csv(D/'slot_test_v1/slot_test_events.csv.gz')
 meta=pd.read_csv(D/'close_v15_e5l8zikv/summary.csv')
 ref=pd.read_csv(D/'budget_v18/per_seed.csv')
 rows=[]
 for case in (1,2,3):
  r=plan.iloc[case-1]
  a=meta[meta.case==case].iloc[0]
  require((a.pcap,a.start,a.end)==(r.source_pcap,pd.Timestamp(r.start_utc).value,pd.Timestamp(r.end_utc).value),'split')
  ev=events[(events.source_pcap==a.pcap)&(events.segment==a.segment)]
  ids={}
  seq=ns['tr'][case]
  syn=[(t,ids.setdefault(tuple(k),len(ids))) for t,*k in ev[['timestamp_ns','src_ip','src_port','dst_ip','dst_port']].itertuples(index=False,name=None)]
  require(syn==[(t,i) for t,i,e,c in seq if e=='syn'],'FID')
  keys=list(ids)
  decisions=[]
  for seed in range(10):
   m=list(range(32768));random.Random(seed).shuffle(m)
   decisions.append(ns['simulate'](seq,m,1,'both',4096,2048))
  for i,(g,v) in ns['votes'][case,'both'].items():
   rows.append([case,*keys[i],g]+[int(v and x[i]=='admitted') for x in decisions])
 df=pd.DataFrame(rows,columns=['case','src_ip','src_port','dst_ip','dst_port','group']+['s'+str(i) for i in range(10)])
 require(not df.duplicated(list(df.columns[:5])).any(),'duplicate')
 for g,n in [('normal',3438),('background',779),('candidate',23516)]:
  z=df[df.group==g]
  q=ref[(ref.module=='p4')&(ref.policy=='both')&(ref.group==g)&(ref.seed>=0)].sort_values('seed')
  require(len(z)==n and q.seed.tolist()==list(range(10)) and z.iloc[:,6:].sum().tolist()==q.alerts.tolist(),'seed '+g)
 require(len(df)==27733,'total')
 rates=df.groupby('group').mean(numeric_only=True)[['s'+str(i) for i in range(10)]].mean(axis=1)*100
 require(rates.round(5).to_dict()==dict(normal=0.29087,background=1.54044,candidate=99.56965),'frozen rates')
 print(rates)
 df.to_csv(O/'v18_rows.csv.gz',index=False)
 z=df.groupby('group').size().to_frame('n')
 z['mean_alerts']=df.iloc[:,6:].mean(axis=1).groupby(df.group).sum()
 z['mean_pct']=rates
 z.to_csv(O/'frozen.csv')
if __name__=='__main__':freeze()
