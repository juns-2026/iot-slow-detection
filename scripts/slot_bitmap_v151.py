from pathlib import Path
from collections import Counter,defaultdict
from statistics import mean
import random,csv,gzip,heapq,itertools
root=Path('results/experiment3')
out=root/'slot_bitmap_v151'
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
ref={(int(x['seed']),int(x['gate']),x['policy'],x['allocator'],x['group']):x for x in read(root/'joint_close_v15/per_seed.csv')}
def run(seq,m,gate,pol,limit):
    words=[0xffffffff]*32;cur=0;due=[];active={};ways=Counter();first={}
    def release(i):
        exp,pos,flags=active.pop(i)
        j,b=divmod(pos,32)
        check(not (words[j]>>b&1))
        words[j]|=1<<b
        ways[m[i]]-=1
    for t,i,e,count in seq:
        while due and due[0][0]<=t:
            exp,k=heapq.heappop(due)
            if k in active and active[k][0]==exp:release(k)
        if e!='syn':
            if i not in active:continue
            if e=='rst':release(i)
            elif pol=='both':
                active[i][2]|=int(e[-1])
                if active[i][2]==3:release(i)
            continue
        if i in active:continue
        if gate and count<2:r='gate_denied'
        else:
            start=cur;cur=(cur+1)&31
            for offset in range(limit):
                j=(start+offset)&31
                word=words[j]
                if word:break
            if not word:r='full' if len(active)==1024 else 'local_miss'
            elif ways[m[i]]>=2:r='collision'
            else:
                b=(word&-word).bit_length()-1
                pos=j*32+b;words[j]=word&(word-1)
                exp=((t+4999999999)//5000000000+6)*5000000000
                active[i]=[exp,pos,0];heapq.heappush(due,(exp,i))
                ways[m[i]]+=1;r='admitted'
        first.setdefault(i,r)
    check(sum(x.bit_count() for x in words)+len(active)==1024)
    return first
rows=[]
for seed in range(-1,10):
    m=list(range(32768))
    if seed>=0:random.Random(seed).shuffle(m)
    m=[i%4096 for i in m]
    for gate,pol,n in itertools.product([0,1],['rst','both'],[1,2,4,32]):
        groups=defaultdict(Counter)
        for case,seq in tr.items():
            first=run(seq,m,gate,pol,n)
            for i,(g,v) in votes[case,pol].items():
                r=first[i];c=groups[g];c['n']+=1;c[r]+=1;c['alerts']+=v*(r=='admitted')
        for g,c in groups.items():
            if n==32:
                for k in ('alerts','full','admitted','collision','gate_denied','n'):
                    check(c[k]==int(ref[seed,gate,pol,'pool',g][k]))
            rows.append(dict(seed=seed,gate=gate,policy=pol,words=n,group=g,n=c['n'],pct=100*c['alerts']/c['n'],**{k:c[k] for k in ['alerts','gate_denied','full','local_miss','collision','admitted']}))
    print('pool matched',seed,flush=True)
save('per_seed.csv',rows)
summary=[]
for r in rows:
    if r['seed']!=0:continue
    keys=['gate','policy','words','group','n']
    z=[x for x in rows if x['seed']>=0 and all(x[k]==r[k] for k in keys)]
    summary.append({k:r[k] for k in keys}|{k:mean(x[k] for x in z) for k in ['pct','alerts','full','local_miss','collision','gate_denied']})
save('summary.csv',summary)
