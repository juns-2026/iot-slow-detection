from pathlib import Path
from collections import Counter,defaultdict
from statistics import mean
import random,csv,gzip,heapq,itertools
root=Path('results/experiment3')
out=root/'joint_close_v15'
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
ref={(int(x['case']),int(x['gate']),x['policy'],x['allocator'],x['group']):int(x['alerts']) for x in read(src/'scores.csv') if x['slots']=='1024'}
prior={(x['model'],int(x['seed']),x['group']):int(x['alerts']) for x in read(root/'tofino/tna_v14_6PdZVx/paired.csv') if x['model'].endswith('_dual')}
def replay(seq,mapping,gate,policy,alloc,cap):
    active={};used=set();due=[];ways=Counter();first={};head=0
    def free(i):
        used.remove(active.pop(i)[1]);ways[mapping[i]]-=1
    for t,i,e,count in seq:
        while due and due[0][0]<=t:
            exp,k=heapq.heappop(due)
            if k in active and active[k][0]==exp:free(k)
        if e!='syn':
            if policy=='fixed' or i not in active:continue
            if e=='rst':free(i)
            elif policy=='both':
                active[i][2]|=int(e[-1])
                if active[i][2]==3:free(i)
            continue
        if i in active:continue
        if gate and count<2:r='gate_denied'
        elif len(active)>=cap:r='full'
        elif alloc=='fifo' and head in used:r='busy_head'
        elif ways[mapping[i]]>=2:r='collision'
        else:
            r='admitted';exp=((t+4999999999)//5000000000+6)*5000000000
            slot=head if alloc=='fifo' else i
            used.add(slot);active[i]=[exp,slot,0];heapq.heappush(due,(exp,i))
            ways[mapping[i]]+=1;head=(head+1)%cap
        first.setdefault(i,r)
    return first
rows=[]
for seed in range(-2,10):
    m=list(range(32768))
    if seed>=0:random.Random(seed).shuffle(m)
    if seed!=-2:m=[i%4096 for i in m]
    for gate,policy,alloc in itertools.product([0,1],['fixed','rst','both'],['fifo','pool']):
        cap=1024
        if seed!=-2 and policy=='fixed' and alloc=='fifo':
            actual=Counter()
            for case,seq in tr.items():
                trial=replay(seq,m,gate,policy,alloc,1536)
                for i,(g,v) in votes[case,policy].items():actual[g]+=v*(trial[i]=='admitted')
            for g,val in actual.items():check(val==prior['on_dual' if gate else 'off_dual',seed,g])
        groups=defaultdict(Counter)
        for case,seq in tr.items():
            first=replay(seq,m,gate,policy,alloc,cap)
            casealerts=Counter()
            for i,(g,v) in votes[case,policy].items():
                r=first[i];c=groups[g];c['n']+=1;c[r]+=1
                y=v*(r=='admitted');c['alerts']+=y;casealerts[g]+=y
            if seed==-2:
                for g,val in casealerts.items():check(val==ref[case,gate,policy,alloc,g])
        for g,c in groups.items():
            rows.append(dict(seed=seed,gate=gate,policy=policy,allocator=alloc,group=g,n=c['n'],pct=100*c['alerts']/c['n'],**{k:c[k] for k in ['alerts','gate_denied','full','busy_head','collision','admitted']}))
    print('verified',seed,flush=True)
save('per_seed.csv',rows)
summary=[]
for r in rows:
    if r['seed']!=0:continue
    keys=['gate','policy','allocator','group','n']
    z=[x for x in rows if x['seed']>=0 and all(x[k]==r[k] for k in keys)]
    summary.append({k:r[k] for k in keys}|{k:mean(x[k] for x in z) for k in ['pct','alerts','full','busy_head','collision','gate_denied']})
save('summary.csv',summary)
