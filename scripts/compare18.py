from freeze18 import O,pd,require
def compare(a,b,v):
 v=v.copy();v['protocol']='TCP'
 keys=['case','src_ip','src_port','dst_ip','dst_port','protocol']
 seeds=['s'+str(i) for i in range(10)]
 x=a.merge(v,on=keys+['group'],how='left',validate='1:1').merge(b,on=keys,how='left',validate='1:1')
 require(x.s0.count()==len(v),'V18 missing keys or group mismatch')
 x['V18']=x[seeds].mean(axis=1,skipna=False)
 x['B']=x.alert_bursts.gt(0).astype(float).where(x.bursts.notna())
 tab=[];coverage=[]
 for g,y in x.groupby('group'):
  z=y.dropna(subset=['V18','B','A'])
  require(len(z)>0,g)
  coverage.append([g,len(y),y.protocol.eq('TCP').sum(),y.B.count(),y.V18.count(),len(z),100*len(z)/len(y)])
  for model in ['A','B','V18']:
   counts=z[seeds].sum() if model=='V18' else z[[model]].sum()
   tab.append([g,model,len(z),counts.mean(),100*counts.mean()/len(z),100*counts.min()/len(z),100*counts.max()/len(z)])
 return x,pd.DataFrame(coverage,columns=['group','A_all','TCP','B_present_all_protocols','V18_present','common','common_pct']),pd.DataFrame(tab,columns=['group','model','n','mean_alerts','pct','min_pct','max_pct'])
if __name__=='__main__':
 x,c,t=compare(*(pd.read_csv(O/(f+'_rows.csv.gz')) for f in ['A','B','v18']))
 for df,name in [(c,'coverage'),(t,'three_way')]:
  print(df.round(4).to_string(index=False));df.to_csv(O/(name+'.csv'),index=False)
 x.to_csv(O/'audit_local.csv.gz',index=False)
