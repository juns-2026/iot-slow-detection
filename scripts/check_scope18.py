from freeze18 import O,require,pd,prefix
import numpy as np,sqlite3
from contextlib import closing
from pathlib import Path
from sklearn.metrics import confusion_matrix
D=Path('results/experiment3')
out=O/'scope'
out.mkdir(exist_ok=True)
key=['case','src_ip','src_port','dst_ip','dst_port','protocol']
x=pd.read_csv(O/'audit_local.csv.gz')
require(len(x)==64182 and not x.duplicated(key).any() and x.B.notna().all(),'key')
def save(name,f):
 f.to_csv(out/(name+'.csv'),index=False)
 print(name,f.round(4).to_string(index=False),sep='\n')
rows=[]
for g,y in x.groupby('group'):
 for name,z in [('all',y),('tcp',y[y.protocol=='TCP']),('common',y[y.V18.notna()]),('tcp_excluded',y[(y.protocol=='TCP')&y.V18.isna()]),('udp',y[y.protocol=='UDP'])]:
  if not len(z):continue
  for model in ['A','B','V18']:
   v=z[model].dropna()
   rows.append([g,name,model,len(z),len(v),v.sum() if len(v) else np.nan,v.mean()*100])
save('scope',pd.DataFrame(rows,columns=['group','scope','model','total','observed','alarms','observed_pct']))
x['scope']=np.where(x.V18.notna(),'common',np.where(x.protocol=='TCP','other_TCP','UDP'))
x['burst_band']=pd.cut(x.bursts,[0,1,3,10,np.inf],labels=['1','2-3','4-10','11+'])
save('B_bursts',x.groupby(['group','scope','burst_band'],observed=True).agg(n=('B','size'),alarms=('B','sum'),bursts=('bursts','sum'),burst_alarms=('alert_bursts','sum')).reset_index())
s=prefix('train_baseline_a.py','# 混淆矩阵的行')
require(np.array_equal(confusion_matrix(s['y_test'],s['pred']),pd.read_csv(O/'A_matrix.csv',index_col=0).values),'A matrix')
tree=s['tree'];features=s['features']
del s['x_train'],s['x_test']
plan=pd.read_csv('records/horuseye_evaluation_plan.csv')
tables=[]
for case in (1,2,3):
 r=plan.iloc[case]
 sql=s['query'].replace('SELECT evaluation_label,','SELECT src_ip,src_port,dst_ip,dst_port,protocol,first_ns,last_ns,').replace('FROM reviewed_flows','FROM flows')+' AND source_pcap=? AND start_utc=? AND end_utc=?'
 dbpath=(s['data']/(Path(r.source_pcap).stem+'.sqlite')).resolve()
 with closing(sqlite3.connect(dbpath.as_uri()+'?mode=ro',uri=True)) as db:
  t=pd.read_sql_query(sql,db,params=('test',r.source_pcap,r.start_utc,r.end_utc))
 t['case']=case;tables.append(t)
x=x.merge(pd.concat(tables),on=key,how='left',validate='1:1')
X=x[features].to_numpy(dtype=np.float32)
require(np.isfinite(X).all() and np.array_equal(tree.predict(X)!=0,x.A),'A rows')
x['leaf']=tree.apply(X)
x['predicted']=np.array(s['labels'])[tree.predict(X)]
x['small_syn']=(x.syn_count.between(1,9)&(x.packet_count<=255)&(x.frame_bytes_total>61)&(x.max_frame_bytes<=1036))
require((x.loc[x.small_syn,'predicted']=='DDOS-SLOWLORIS').all(),'A path')
save('A_paths',x.groupby(['group','scope','leaf','predicted','small_syn']).size().reset_index(name='n'))
p=pd.read_csv(D/'slot_test_v1/predictions.csv.gz')
p['case']=np.where(p.group=='normal',1,p.segment+1);p['protocol']='TCP'
z=x[x.V18.notna()].merge(p,on=key+['group'],suffixes=('_whole',''),validate='1:1')
require(len(z)==27733,'join')
z['prefix_A']=tree.predict(z[features].to_numpy(dtype=np.float32))!=0
z['pre_syn']=z.first_ns_whole<z.first_ns
z['later']=z.last_ns>=z.decision_ns
z['window_s']=(z.decision_ns-z.first_ns)/1e9
z['replaced']=z.A!=z.prefix_A
save('window',z.groupby('group').agg(n=('A','size'),A=('A','sum'),A_prefix=('prefix_A','sum'),changed=('replaced','sum'),binary_fixed=('unlimited','sum'),pre_syn=('pre_syn','sum'),later=('later','sum'),window_min=('window_s','min'),window_max=('window_s','max')).reset_index())
