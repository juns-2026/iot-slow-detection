from pathlib import Path
from collections import Counter,defaultdict
from statistics import mean
import random,csv,gzip,heapq,itertools
root=Path('results/experiment3')
out=root/"bmv2/serial_v19"
out.mkdir(parents=True,exist_ok=True)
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
import struct
fmt=struct.Struct('!IBHBIIHIIIHB')
def emit(op,idx,pair,w=0,old=0,new=0,pos=0,word=0,chosen=0,status=0):
 buf.extend(fmt.pack(len(buf)//33+1,op,idx,w,old,new,pos,*pair,word,chosen,status))
ref=read(root/'budget_v18/per_seed.csv')
def simulate(seq,m,gate,pol,d,cap):
 d=[[0,0] for _ in range(d)]
 words=[0xffffffff]*(cap//32)
 cur=gen=used=0
 first={};due=[];fin=Counter()
 def update(idx,pair,w,old,new):
    nonlocal used
    ok=pair[w]==old
    p=(old or new)&2047
    emit(3 if new else 4,idx,pair,w,old,new,p,words[p//32] if ok else 0,status=0 if ok else 3)
    if not ok:return False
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
        update(idx,d[idx],w,v,0)
    f=m[i];idx=f%len(d);tag=f//len(d)
    pair=d[idx]
    emit(1,idx,pair)
    hits=[w for w,v in enumerate(pair) if v and (v>>11)&7==tag]
    check(len(hits)<=1)
    if hits:
        w=hits[0];v=pair[w]
        if e=='syn':continue
        if e!='rst' and pol=='both':fin[v]|=int(e[-1])
        if e=='rst' or fin[v]==3:
            check(update(idx,pair,w,v,0))
            check(not update(idx,pair,w,v,0))
        continue
    if e!='syn':continue
    if gate and count<2:r='gate_denied'
    else:
        j=cur;cur=(cur+1)%(cap//32)
        word=words[j]
        emit(2,idx,pair,word=word,chosen=j*32+(word&-word).bit_length()-1 if word else 65535,status=0 if word else 2)
        if not word:r='full' if used==cap else 'local_miss'
        elif 0 not in pair:r='collision'
        else:
            gen+=1;check(gen<2**18)
            pos=j*32+(word&-word).bit_length()-1
            v=gen<<14|tag<<11|pos
            w=pair.index(0)
            check(update(idx,pair,w,0,v))
            check(not update(idx,pair,w,0,v))
            heapq.heappush(due,(((t+4999999999)//5000000000+6)*5000000000,idx,w,v))
            r='admitted'
    first.setdefault(i,r)
 check(used==sum(bool(v) for pair in d for v in pair)==cap-sum(x.bit_count() for x in words))
 return first
counts=[]
m=list(range(32768));random.Random(0).shuffle(m)
groups=defaultdict(Counter)
for case in (1,2,3):
 buf=bytearray()
 first=simulate(tr[case],m,1,'both',4096,2048)
 for i,(g,v) in votes[case,'both'].items():
    r=first[i];c=groups[g];c[r]+=1;c['n']+=1;c['alerts']+=v*(r=='admitted')
 (out/f'case{case-1}.bin').write_bytes(buf)
 counts.append(len(buf)//33)
for g,c in groups.items():
 x,=[x for x in ref if (x['seed'],x['module'],x['policy'],x['group'])==('0','p4','both',g)]
 for k in c:check(c[k]==int(x[k]))
 print(g,c)
assert len(groups)==3 and sum(len(votes[c,'both']) for c in tr)==27733
buf=bytearray()
for b in range(32):
 for j in range(64):
    pos=j*32+b;word=(0xffffffff<<b)&0xffffffff
    emit(2,pos,[0,0],word=word,chosen=pos)
    emit(3,pos,[0,0],new=16384+pos,pos=pos,word=word)
for j in range(64):emit(2,0,[16384,0],chosen=65535,status=2)
emit(4,0,[16384,0],old=16384)
emit(2,0,[0,0],word=1)
emit(3,0,[0,0],new=32768,word=1)
emit(4,0,[32768,0],old=16384,status=3)
emit(1,0,[32768,0])
(out/"case3.bin").write_bytes(buf);counts.append(len(buf)//33)
(out/'counts.txt').write_text(' '.join(map(str,counts)))
print('V18 seed 0 matched',counts,sum(counts))
