from collections import deque,Counter
from socket import inet_aton
from zlib import crc32
from pathlib import Path
import pandas as pd
from replay_slots import DATA,NS,KEY,with_counts
from check_slot_fifo_v1 import fmt
d=DATA/'slot_test_v1'
out=DATA/'bmv2'/'slot_fifo_v1'
out.mkdir(parents=True,exist_ok=True)
events=pd.read_csv(d/'slot_test_events.csv.gz')
occ=pd.read_csv(d/'occupancy.csv')
pred=pd.read_csv(d/'predictions.csv.gz')
# 1 denied, then 768 allocated, repeat, full, exact expiry, repeat, partial tick.
key=lambda i:('192.0.2.1',i,'192.0.2.2',80)
edge=[(0,key(i)) for i in range(769)]+[(1,key(1)),(2,key(770)),(30*NS,key(1)),(30*NS+1,key(1)),(30*NS+2,key(771))]
cases=[('edge',0,edge)]
for (name,seg),g in events.groupby(['source_pcap','segment'],sort=True):
    cases.append((name,seg,[(t,tuple(k)) for t,*k in g[['timestamp_ns']+KEY].itertuples(index=False,name=None)]))
assert [len(a) for _,_,a in cases]==[774,4887,24071,1648]
for case,(name,seg,raw) in enumerate(cases):
    stream,_=with_counts([(t,k,0,-1) for t,k in raw],256)
    active={}; expiry=deque(); ids={}; first={}; counts=Counter()
    alloc=peak=0
    with (out/f'case{case}.bin').open('wb') as f:
        for seq,(now,k,_,_,v) in enumerate(stream,1):
            fid=ids.setdefault(k,len(ids))
            assert fid<32768
            while expiry and expiry[0][0]<=now:
                del active[expiry.popleft()[1]]
            tick,rem=divmod(now,5*NS)
            until=0
            slot=65535
            if k in active:
                status=3
                until,slot=active[k]
            elif v<2: status=1
            elif len(active)==768: status=2
            else:
                status=0
                slot=alloc%768
                alloc+=1
                until=(now+30*NS+5*NS-1)//(5*NS)
                active[k]=(until,slot)
                expiry.append((until*5*NS,k))
            first.setdefault(k,(now,status))
            peak=max(peak,len(active))
            counts[status]+=1
            ip=inet_aton(k[0])
            f.write(fmt.pack(seq,ip,now//(10*NS),fid,tick,int(rem!=0),crc32(ip)&255,v,status,slot,until))
    if case:
        ref,=occ[(occ.pcap==name)&(occ.segment==seg)&(occ.method=='gate768')].itertuples()
        assert [counts[i] for i in range(4)]==[ref.allocations,ref.gate_denied_events,ref.full_events,ref.repeat_syn]
        assert peak==ref.peak_slots
        sub=pred[(pred.group.eq('normal')==name.startswith('Benign'))&(pred.segment==seg)]
        for *k,t,s in sub[KEY+['first_ns','gate768_status']].itertuples(index=False,name=None):
            assert first[tuple(k)]==(t,s)
    else:
        assert counts=={0:770,1:1,2:1,3:2}
    print(name,seg,'分配/门槛拒绝/满槽/重复',[counts[i] for i in range(4)],'峰值',peak)
