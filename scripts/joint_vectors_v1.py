from pathlib import Path
from collections import Counter
from socket import inet_aton
import json,shutil
import pandas as pd
from check_joint_v1 import fmt,request,check
from prepare_planter_v1 import encode,DATA
from replay_slots import KEY,NS
from check_slot_fifo_v1 import fmt as fifo
d=DATA/'slot_test_v1'
out=DATA/'bmv2'/'joint_v1'
out.mkdir(exist_ok=True)
planter=out.parent/'planter_v1'
shutil.copyfile(planter/'entries.txt',out/'entries.txt')
spec=json.loads((planter/'encoding.json').read_text())
frames=pd.read_csv(d/'predictions.csv.gz')
events=pd.read_csv(d/'slot_test_events.csv.gz')
results=Counter()
assert fmt.size==57
for case,((name,seg),g) in enumerate(events.groupby(['source_pcap','segment'],sort=True)):
    vectors=[]
    ids={}
    data=(out.parent/'slot_fifo_v1'/f'case{case+1}.bin').read_bytes()
    assert len(data)==len(g)*fifo.size
    for row,(t,*k) in zip(fifo.iter_unpack(data),g[['timestamp_ns']+KEY].itertuples(index=False,name=None)):
        seq,ip,epoch,fid,tick,partial,*answer=row
        assert ip==inet_aton(k[0]) and epoch==t//(10*NS) and tick==t//(5*NS)
        ids.setdefault(tuple(k),(seq,ip,fid,t,answer[2]))
        vec=fmt.pack(*row[:6],0,*([0]*6),*answer,*([0]*7),255,0)
        vectors.append((t,1,seq,vec))
    sub=frames[(frames.group.eq('normal')==name.startswith('Benign'))&(frames.segment==seg)]
    for r,bins in zip(sub.itertuples(),encode(sub,spec).itertuples(index=False,name=None)):
        seq,ip,fid,t,status=ids[(r.src_ip,r.src_port,r.dst_ip,r.dst_port)]
        assert t==r.first_ns and status==r.gate768_status and r.decision_ns%(5*NS)==0
        ok=status==0
        features=[r.packet_count,r.max_frame_bytes,r.duration_ns,r.syn_count,r.ack_count,r.fin_count]
        vec=fmt.pack(seq,ip,r.decision_ns//(10*NS),fid,r.decision_ns//(5*NS),0,1,*features,
            0,0,4 if ok else 5,0,0,*(bins if ok else [0]*7),r.unlimited if ok else 255,r.gate768)
        vectors.append((r.decision_ns,0,seq,vec))
        results[r.group]+=r.gate768
    vectors.sort()
    assert len(vectors)==[8325,47008,3006][case]
    with (out/f'case{case}.bin').open('wb') as f:
        for _,_,_,v in vectors:
            assert request(v)[52:]==bytes(19)
            f.write(v)
    print(name,seg,'requests',len(g),'decisions',len(sub),'frames',len(vectors))
assert results=={'normal':10,'candidate':16147,'background':12}
print('Expected final alarms',dict(results))
