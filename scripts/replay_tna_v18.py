from pathlib import Path
from collections import Counter,defaultdict
from statistics import mean
import random,csv,gzip,heapq,itertools
root=Path('results/experiment3')
out=root/"budget_v18"
out.mkdir(exist_ok=True)
def read(p):
    with (gzip.open(p,'rt') if p.suffix=='.gz' else p.open()) as f:return list(csv.DictReader(f))
def save(name,rows):
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
def check(ok): 
    if not ok:raise ValueError('paired replay mismatch')
src=root/'score_v15_7d0kkzo9'
tr=defaultdict(list)
for x in read(root/'close_v15_e5l8zikv/trace.csv.gz'):
    tr[int(x['case'])].append((int(x['ns']),int(x['fid']),x['event'],int(x['count'])))
votes=defaultdict(dict)
for x in read(src/'votes.csv.gz'):
    votes[int(x['case']),x['policy']][int(x['fid'])]=(x['group'],int(x['vote']))
ref=read(root/'slot_bitmap_v151/per_seed.csv')
def simulate(seq,m,gate,pol,d,cap):
 d=[[0,0] for _ in range(d)]
 words=[0xffffffff]*(cap//32)
 cur=gen=used=0
 first={};due=[];fin=Counter()
 def update(pair,w,old,new):
    nonlocal used
    if pair[w]!=old:return False
    pos=(old or new)&(cap-1)
    j,b=divmod(pos,32)
    check(bool(words[j]&(1<<b))==bool(new))
    words[j]^=1<<b
    used+=1 if new else -1
    pair[w]=new
    return True
 for t,i,e,count in seq:
    while due and due[0][0]<=t:
        _,idx,w,v=heapq.heappop(due)
        update(d[idx],w,v,0)
    f=m[i];idx=f%len(d);tag=f//len(d)
    pair=d[idx]
    hits=[w for w,v in enumerate(pair) if v and (v>>11)&7==tag]
    check(len(hits)<=1)
    if hits:
        w=hits[0];v=pair[w]
        if e=='syn':continue
        if e!='rst' and pol=='both':fin[v]|=int(e[-1])
        if e=='rst' or fin[v]==3:
            check(update(pair,w,v,0))
            check(not update(pair,w,v,0))
        continue
    if e!='syn':continue
    if gate and count<2:r='gate_denied'
    else:
        j=cur;cur=(cur+1)%(cap//32)
        word=words[j]
        if not word:r='full' if used==cap else 'local_miss'
        elif 0 not in pair:r='collision'
        else:
            gen+=1;check(gen<2**18)
            pos=j*32+(word&-word).bit_length()-1
            v=gen<<14|tag<<11|pos
            w=pair.index(0)
            check(update(pair,w,0,v))
            check(not update(pair,w,0,v))
            heapq.heappush(due,(((t+4999999999)//5000000000+6)*5000000000,idx,w,v))
            r='admitted'
    first.setdefault(i,r)
 check(used==sum(bool(v) for pair in d for v in pair)==cap-sum(x.bit_count() for x in words))
 return first
rows=[]
for seed in range(-1,10):
 m=list(range(32768))
 if seed>=0:random.Random(seed).shuffle(m)
 for name,gate,d,cap in [('nogate',0,4096,1024),('packed',1,4096,1024),('n4',0,4096,2048),('n8',0,8192,2048),('n16',0,16384,2048),('p4',1,4096,2048)]:
  for pol in ('rst','both'):
   groups=defaultdict(Counter)
   for case,seq in tr.items():
    first=simulate(seq,m,gate,pol,d,cap)
    for i,(g,v) in votes[case,pol].items():
     r=first[i];c=groups[g];c[r]+=1;c['n']+=1;c['alerts']+=v*(r=='admitted')
   for g,c in groups.items():
    y=dict(seed=seed,module=name,policy=pol,group=g)
    for k in 'alerts admitted n full collision local_miss gate_denied'.split():y[k]=c[k]
    if cap==1024:
     x,=[x for x in ref if (int(x['seed']),int(x['gate']),x['policy'],x['group'],x['words'])==(seed,gate,pol,g,'1')]
     for k in c:check(int(x[k])==c[k])
    rows.append(y)
 print('checked',seed,flush=True)
check(len(rows)==396)
save('per_seed.csv',rows)
summary=[]
for y in rows:
 if y['seed']!=0:continue
 key={k:y[k] for k in ('module','policy','group','n')}
 z=[100*x['alerts']/x['n'] for x in rows if x['seed']>=0 and all(x[k]==v for k,v in key.items())]
 check(len(z)==10)
 summary.append(dict(**key,mean_pct=mean(z),min_pct=min(z),max_pct=max(z)))
save('rates.csv',summary)
