"""Generate the oracle as the unprivileged project user."""
import socket,struct,zlib
from replay_slots import DATA,KEY,NS,with_counts
import pandas as pd

d=DATA/'slot_test_v1'
out=DATA/'bmv2'/'counter_v1'
out.mkdir(parents=True,exist_ok=True)
e=pd.read_csv(d/'slot_test_events.csv.gz')
occ=pd.read_csv(d/'occupancy.csv')
assert len(e)==30606
sets=[]
for (pcap,seg),g in e.groupby(['source_pcap','segment'],sort=True):
    assert g.timestamp_ns.is_monotonic_increasing
    raw=[(t,tuple(k),0,-1) for t,*k in g[['timestamp_ns']+KEY].itertuples(index=False,name=None)]
    stream,repl=with_counts(raw,256)
    r,=occ[(occ.pcap==pcap)&(occ.segment==seg)&(occ.method=='gate768')].itertuples()
    assert len(stream)==r.events and repl==r.replacements
    sets.append((pcap.split('.')[0]+str(seg),stream))
# The real segments have no replacements. Force a collision in a separate test.
a='192.0.2.1'
idx=lambda ip:zlib.crc32(socket.inet_aton(ip))%256
b=next(ip for ip in (f'198.18.{i//256}.{i%256}' for i in range(65536)) if idx(ip)==idx(a))
test=[(0,a),(1,a),(2,a),(10,a),(30,a),(200,a),(201,b),(202,a)]
stream,repl=with_counts([(t*NS,(ip,),0,-1) for t,ip in test],256)
assert repl==2 and [v[-1] for v in stream]==[1,2,3,2,1,1,1,1]
sets.insert(0,('edge',stream))
assert [len(s) for _,s in sets]==[8,4887,24071,1648]
for i,(name,stream) in enumerate(sets):
    path=out/f'case{i}.bin'
    with path.open('wb') as f:
        for seq,(t,k,_,_,n) in enumerate(stream,1):
            f.write(struct.pack('!I4sIBHB',seq,socket.inet_aton(k[0]),t//(10*NS),idx(k[0]),n,int(n>=2)))
    print(name,len(stream),'计数达到门槛',sum(v[-1]>=2 for v in stream))
