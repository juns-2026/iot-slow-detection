"""Emit 57 expected bytes + 50 bytes of original timestamps, wire length and header slices.
Only the first 20 bytes of the event and 50 header bytes go to the switch (no expected outputs).
"""
import struct,shutil
from collections import deque
from contextlib import closing
from socket import inet_ntoa
from pathlib import Path
import pandas as pd
from check_joint_v1 import fmt
from replay_slots import DATA,NS,KEY
base=DATA/'bmv2'
out=base/'packet_v1'
class Case:
    def __init__(self,i,plan,events):
        self.i=i
        self.start=pd.Timestamp(plan.start_utc_inclusive).value
        self.end=pd.Timestamp(plan.end_utc_exclusive).value
        self.expected=int(plan.frame_count)
        self.frames=self.total=self.admitted=self.matched=0
        self.last=self.start
        self.ids={}; self.req=deque(); self.pending=deque(); self.acc={}
        for t,*k in events[['timestamp_ns']+KEY].itertuples(index=False,name=None):
            self.ids.setdefault(tuple(k),len(self.ids))
            self.req.append((t,tuple(k)))
        assert len(self.ids)<32767
        self.vectors=deque()
        for v in fmt.iter_unpack((base/'joint_v1'/f'case{i}.bin').read_bytes()):
            if v[6]: self.pending.append(v)
            else: self.vectors.append(v)
        assert len(self.vectors)==len(self.req)
        self.tmp=out/f'case{i}.tmp'
        self.file=self.tmp.open('wb')
    def flush(self,t):
        while self.pending and self.pending[0][4]*5*NS<=t:
            v=list(self.pending.popleft())
            if v[15]==4:
                a=self.acc[v[3]]
                assert a[0]==v[0] and a[1]==v[4]
                actual=[a[4],a[5],a[3]-a[2],*a[6:]]
                assert actual==v[7:13],(self.i,v[0],actual,v[7:13])
                self.matched+=1
            else:
                assert v[15]==5
                v[7:13]=[0]*6
            self.file.write(fmt.pack(*v)+bytes(50))
    def packet(self,t,wire,h):
        assert self.last<=t<self.end and 0<wire<=65535 and len(h)==40 and h[9]==6
        self.last=t
        self.flush(t)
        self.total+=1
        src=h[12:16]
        sp,dp=struct.unpack('!HH',h[20:24])
        key=(inet_ntoa(src),sp,inet_ntoa(h[16:20]),dp)
        fid=self.ids.get(key,32767)
        flags=h[33]
        tick,rem=divmod(t,5*NS)
        if flags&18==2:
            assert self.req.popleft()==(t,key)
            v=self.vectors.popleft()
            assert v[1]==src and v[3]==fid and v[4]==tick
            if v[15]==0:
                self.acc[fid]=[v[0],v[17],t,t,0,0,0,0,0]
                self.admitted+=1
        else:
            v=[self.total,src,t//(10*NS),fid,tick,int(rem!=0),0,*([0]*6),0,0,6,0,0,*([0]*7),255,0]
        a=self.acc.get(fid)
        if a and tick<a[1]:
            a[3]=t
            a[4]+=1
            assert a[4]<=65535
            a[5]=max(a[5],wire)
            for j,m in enumerate([2,16,1]):a[6+j]+=int(bool(flags&m))
        self.file.write(fmt.pack(*v)+struct.pack('!QH',t,wire)+h)
    def finish(self):
        self.flush(self.end)
        self.file.close()
        assert self.frames==self.expected and not self.req and not self.vectors and not self.pending
        assert self.matched==self.want,(self.matched,self.want)
        self.tmp.replace(out/f'case{self.i}.bin')
        print('case',self.i,'frames',self.frames,'TCP',self.total,'prefixes verified',self.matched,flush=True)

def main():
    from build_experiment3_paired_features import RawPcapReader,dpkt,RAW
    if not __debug__: raise ValueError('Assertions required')
    out.mkdir(exist_ok=True)
    shutil.copyfile(base/'joint_v1'/'entries.txt',out/'entries.txt')
    plan=pd.read_csv('records/pcap_time_split_draft.csv')
    events=pd.read_csv(DATA/'slot_test_v1'/'slot_test_events.csv.gz')
    pred=pd.read_csv(DATA/'slot_test_v1'/'predictions.csv.gz')
    cases=[]
    for i,((name,seg),g) in enumerate(events.groupby(['source_pcap','segment'],sort=True)):
        r=plan[(plan.source_pcap==name)&(plan.split=='test')].sort_values('start_utc_inclusive').iloc[seg-1]
        c=Case(i,r,g)
        c.name=name
        c.want=int(((pred.group.eq('normal')==name.startswith('Benign'))&(pred.segment==seg)&(pred.gate768_status==0)).sum())
        cases.append(c)
    assert len(cases)==3
    for name in dict.fromkeys(c.name for c in cases):
        selected=[c for c in cases if c.name==name]
        with closing(RawPcapReader(str(RAW/name))) as rd:
            assert rd.linktype==1
            for i,(raw,meta) in enumerate(rd,1):
                if i%250000==0: print(name,i,flush=True)
                t=meta.sec*NS+meta.usec*(1 if rd.nano else 1000)
                c=selected[-1] if t>=selected[-1].start else selected[0]
                if not c.start<=t<c.end: continue
                c.frames+=1
                try: ip=dpkt.ethernet.Ethernet(raw).data
                except (dpkt.UnpackError,ValueError): continue
                if not isinstance(ip,dpkt.ip.IP) or ip.mf or ip.offset or not isinstance(ip.data,dpkt.tcp.TCP):continue
                off=14
                while raw[off-2:off] in (b'\x81\x00',b'\x88\xa8',b'\x91\x00'):off+=4
                assert raw[off-2:off]==b'\x08\x00' and raw[off+12:off+16]==ip.src,(name,i)
                j=off+4*ip.hl
                h=raw[off:off+20]+raw[j:j+20]
                assert (h[33]==ip.data.flags&255 and h[16:20]==ip.dst and
                        struct.unpack('!HH',h[20:24])==(ip.data.sport,ip.data.dport))
                c.packet(t,meta.wirelen,h)
        for c in selected:c.finish()
if __name__=='__main__':main()
