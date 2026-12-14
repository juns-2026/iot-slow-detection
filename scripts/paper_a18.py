from freeze18 import O,prefix,pd,require
import numpy as np
from sklearn.metrics import confusion_matrix
s=prefix('run_experiment3_source_comparison.py','# 重建实验二补测')
labels=s['labels']
check=pd.read_csv('results/experiment3/source_comparison.csv').set_index('cohort')
stats=[]
for model,cm,col in [('A',s['actual'],'baseline_alarms'),('history',confusion_matrix(s['y_test'],s['new_prediction'],labels=range(6)),'enhanced_alarms')]:
 require(cm.sum()==477927 and np.array_equal(cm[:,1:].sum(1),check.loc[labels,col]),'matrix totals')
 pd.DataFrame(cm,index=labels,columns=labels).to_csv(O/(model+'_matrix.csv'),index_label='true_label')
 for i,j in [(1,5),(5,1)]:
  n=cm[i].sum()
  stats.append([model,labels[i],n,cm[i,i],cm[i,j],cm[i,3],cm[i,0],100*cm[i,i]/n])
tab=pd.DataFrame(stats,columns=['model','truth','n','correct','other_SYN_or_scan','as_slowloris','as_normal','recall_pct'])
print(tab.to_string(index=False));tab.to_csv(O/'confusion_focus.csv',index=False)
# 按完整方向键重新查询并预测，不依赖两次 SQL 的返回顺序
plan=pd.read_csv('records/horuseye_evaluation_plan.csv')
cols=['src_ip','src_port','dst_ip','dst_port']
rows=[]
for case in [1,2,3]:
 r=plan.iloc[case]
 q=s['original_query'].replace('SELECT evaluation_label,','SELECT '+','.join(cols)+', protocol,')+' AND source_pcap=? AND start_utc=? AND end_utc=?'
 args=('test',r.source_pcap,r.start_utc,r.end_utc)
 def read(name,sql):
  with s['open_ro'](s['data']/name) as db:return pd.read_sql_query(sql,db,params=args)
 a=read('reviewed_flows.sqlite',q)
 require(len(a)==r.reviewed_directional_flows,'reviewed split')
 a['group']='normal' if case==1 else 'candidate'
 if case!=1:
  endpoints=set(a.src_ip)|set(a.dst_ip)
  b=read('DDoS-SlowLoris.sqlite',q.replace('FROM reviewed_flows','FROM flows'))
  b=b[~b.src_ip.isin(endpoints)&~b.dst_ip.isin(endpoints)].copy()
  b['group']='background';a=pd.concat([a,b])
 a['case']=case
 a['A']=(s['baseline'].predict(a[s['base_features']].to_numpy(dtype=np.float32))!=s['normal']).astype(int)
 rows.append(a[['case',*cols,'protocol','group','A']])
a=pd.concat(rows,ignore_index=True)
for g,n,k in [('normal',32565,3629),('background',7602,709),('candidate',24015,23516)]:
 z=a[a.group==g];require((len(z),z.A.sum())==(n,k),g)
a.to_csv(O/'A_rows.csv.gz',index=False)
print('PASS A native counts')
