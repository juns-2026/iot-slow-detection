from freeze18 import O,prefix,pd,require
import extract_horuseye_bursts_batch as b
import inspect,csv
from collections import defaultdict
from tempfile import TemporaryDirectory
s=prefix('score_horuseye_two_feature.py','scored, alarms, unassigned =')
# 仅记录实际进入突发的方向，边界跳过包不计。逐突发校验旧表。
code=inspect.getsource(b.aggregate)
for old,new in [('emit(direction, packets, size, label)','record(state, direction, packets, size, label)\n        emit(direction, packets, size, label)'),('state[2] += 1','members[id(state)].add(direction)\n        state[2] += 1')]:
 require(code.count(old)==1,old);code=code.replace(old,new)
orig=b.aggregate
results=[]
def hook(packet_rows,emit,candidates=None,benign=False):
 case=len(results)+1
 old=pd.read_csv(s['file_for'](case))
 old['alarm']=0
 for p,z in old.groupby('protocol'):
  old.loc[z.index,'alarm']=(s['models'][p].predict(z[s['features']].to_numpy())==-1).astype(int)
 ref=iter(old[['protocol','pk_num','sum_len','label','alarm']].itertuples(index=False,name=None))
 members=defaultdict(set);counts=defaultdict(lambda:[0,0])
 def record(state,d,n,size,label):
  p,k,l,y,v=next(ref)
  require((d[-1],n,size,label)==(p,k,l,y),'burst mismatch')
  for key in members.pop(id(state)):
   counts[key][0]+=1;counts[key][1]+=v
 env={**vars(b),'members':members,'record':record}
 exec(code,env)
 result=env['aggregate'](packet_rows,emit,candidates,benign)
 require(next(ref,None) is None and not members,'burst count')
 results.append((case,counts,old.loc[old.label!='unassigned','alarm'].sum()))
 return result
b.aggregate=hook
with TemporaryDirectory(dir=O) as work:
 b.OUT=O.__class__(work)
 renderer=b.load_renderer()
 plan=list(csv.DictReader(b.PLAN.open()))
 for indices in [[2],[3,4]]:
  b.process_capture(plan[indices[0]-1]['source_pcap'],[(i,plan[i-1]) for i in indices],renderer)
require(len(results)==3 and results[0][2]==20340 and sum(x[2] for x in results[1:])==45432,'B native check')
rows=[[case,*key[:4],{6:'TCP',17:'UDP'}[key[4]],n,k] for case,c,_ in results for key,(n,k) in c.items()]
pd.DataFrame(rows,columns=['case','src_ip','src_port','dst_ip','dst_port','protocol','bursts','alert_bursts']).to_csv(O/'B_rows.csv.gz',index=False)
print('PASS B native counts')
