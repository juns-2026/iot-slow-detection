"""SYN event replay. Exact-key pooled flow slots; optional direct-mapped source table."""
from collections import Counter, deque
from pathlib import Path
from socket import inet_aton
from zlib import crc32
import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

DATA = Path("results/experiment3")
OUT = DATA / "source_budget_v1"
NS = 10**9
KEY = ["src_ip","src_port","dst_ip","dst_port"]
FEATURES = ("packet_count frame_bytes_total min_frame_bytes max_frame_bytes duration_ns "
            "iat_mean_us syn_count ack_count fin_count rst_count protocol_id").split()
CAPS = [0,32,64,128,256,512,576,704,711,724,768,832,1024,1088,1536,1600,2048,2112,2238,2250,4096]


def with_counts(events, size, shift=0):
    table = {}
    collisions = 0
    stream = []
    for now, key, deadline, scored in events:
        src = key[0]
        slot = (crc32(inet_aton(src)) >> shift) % size if size else src
        epoch = now // (10*NS)
        tag, old, value = table.get(slot,(src, epoch, 0))
        if tag != src:
            collisions += 1
            value = 0
        value = min(65535, (value >> min(16,epoch-old))+1)
        table[slot] = (src,epoch,value)
        stream.append((now,key,deadline,scored,value))
    return stream,collisions


def simulate(stream, start, end, gate, cap, n):
    # FIFO is exact because the deadlines are non-decreasing.
    queue = deque()
    active = set()
    per_src = Counter()
    dwell = Counter()
    outcomes = np.full(n,-1,dtype=np.int8)
    peak = peak_src = peak_one = peak_time = 0
    last = start
    repeat = below = full = admitted = 0
    for now,key,deadline,index,value in stream:
        while queue and queue[0][0]<=now:
            expiry, expired = queue.popleft()
            dwell[len(active)] += expiry-last
            last = expiry
            active.remove(expired)
            per_src[expired[0]] -= 1
            if not per_src[expired[0]]:
                del per_src[expired[0]]
        if key in active:
            repeat += 1
            assert index < 0
            continue
        if value < gate:
            below += 1
            status = 1
        elif cap and len(active)>=cap:
            full += 1
            status = 2
        else:
            dwell[len(active)] += now-last
            last = now
            active.add(key)
            queue.append((deadline,key))
            per_src[key[0]] += 1
            peak_src = max(peak_src,len(per_src))
            peak_one = max(peak_one,per_src[key[0]])
            if len(active)>peak:
                peak,peak_time = len(active),now
            admitted += 1
            status = 0
        if index >= 0:
            assert outcomes[index] == -1
            outcomes[index] = status
    while queue and queue[0][0]<=end:
        expiry, expired = queue.popleft()
        dwell[len(active)] += expiry-last
        last = expiry
        active.remove(expired)
    dwell[len(active)] += end-last
    assert sum(dwell.values())==end-start and min(dwell.values())>=0
    assert repeat+below+full+admitted==len(stream) and (not cap or peak<=cap)
    assert (outcomes>=0).all()
    def quantile(q):
        cumulative = 0
        for size in sorted(dwell):
            cumulative += dwell[size]
            if cumulative >= q*(end-start):
                return size
    metrics = dict(allocations=admitted, repeat_syn=repeat, released=admitted-len(active),
                   remaining=len(active), mean_slots=round(sum(k*v for k,v in dwell.items())/(end-start),3),
                   p50_slots=quantile(.5),p95_slots=quantile(.95),p99_slots=quantile(.99),
                   peak_slots=peak,peak_active_sources=peak_src,peak_single_source_slots=peak_one,
                   peak_time_ns=peak_time,gate_denied_events=below,full_events=full)
    return metrics,outcomes


def datasets():
    OUT.mkdir(exist_ok=True)
    workload = DATA/"slot_workload"
    raw = pd.read_csv(workload/"slot_events.csv.gz")
    refs = pd.read_csv(workload/"full_state_workload.csv")
    plan = pd.read_csv("records/pcap_time_split_draft.csv")
    paired = pd.concat([pd.read_csv(DATA/"paired"/f"{s}_paired.csv")
                        for s in ("BenignTraffic","DDoS-SlowLoris")],ignore_index=True)
    fit = paired[paired.role=="fit"]
    model = DecisionTreeClassifier(max_depth=5,class_weight="balanced",random_state=42)
    model.fit(fit[FEATURES],fit.label)
    predictions = pd.read_csv(DATA/"ablation_v1/predictions.csv.gz")
    valid = predictions[predictions.label>=0]
    assert len(raw)==136878 and len(paired)==105022 and len(valid)==16356
    rows, targets, checks = [],[],[]
    for ref in refs.itertuples():
        name,role = ref.pcap,ref.role
        label = int(name.startswith("DDoS"))
        segment, = plan[(plan.source_pcap==name)&(plan.split=="train")].itertuples()
        start = pd.Timestamp(segment.start_utc_inclusive).value
        end = pd.Timestamp(segment.end_utc_exclusive).value
        cut = start+(end-start)*4//5
        if role=="fit":
            end=cut
        else:
            start=cut
        frame = paired[(paired.role==role)&(paired.label==label)].reset_index(drop=True)
        alarms = model.predict(frame[FEATURES]).astype(bool)
        if role=="validation":
            joined = frame.merge(valid[valid.label==label][KEY+["decision_ns","A"]],
                                 on=KEY+["decision_ns"],how="left",validate="one_to_one")
            assert np.array_equal(joined.A,alarms)
        cohort = {tuple(r[:4]):(r[4],r[5],i) for i,r in enumerate(
            frame[KEY+["first_ns","decision_ns"]].itertuples(index=False,name=None))}
        assert len(cohort)==len(frame)
        data=raw[(raw.source_pcap==name)&(raw.role==role)]
        assert len(data)==ref.syn_packets and data.src_ip.nunique()==ref.source_ips
        assert data.timestamp_ns.is_monotonic_increasing
        events=[]
        for now,*parts in data[["timestamp_ns"]+KEY].itertuples(index=False,name=None):
            key=tuple(parts)
            assert start<=now<end
            deadline=start+((now-start+35*NS-1)//(5*NS))*5*NS
            index=-1
            if key in cohort:
                first,decision,index=cohort.pop(key)
                assert first==now and decision==deadline
            events.append((now,key,deadline,index))
        assert not cohort
        yield name,role,events,start,end,alarms,ref

def main():
    rows=[]
    for name,role,events,start,end,alarms,ref in datasets():
        ideal,_=with_counts(events,0)
        for size in [0,16,32,64,128,256]:
            for shift in (range(0,24,3) if size else [0]):
                stream,repl=with_counts(events,size,shift)
                for gate in ([2,4,8,16] if size else [1]):
                    # Compare source decisions before applying flow capacity.
                    changes=sum((a[-1]>=gate)!=(b[-1]>=gate) for a,b in zip(stream,ideal))
                    for cap in ([0,832-size//4] if gate<=2 else [0]):
                        m,status=simulate(stream,start,end,gate,cap,len(alarms))
                        hit,gate_loss,full_loss=np.bincount(status[alarms],minlength=3)
                        assert hit+gate_loss+full_loss==alarms.sum()
                        if not cap:
                            assert not full_loss
                            if not size:
                                assert all(getattr(ref,k)==v for k,v in m.items() if hasattr(ref,k))
                        need=(cap or m['peak_slots'])*48+size*12
                        if cap:
                            assert need==39936
                        rows.append(dict(pcap=name,role=role,source_slots=size,shift=shift,gate=gate,
                            capacity=cap,replacements=repl,changed_requests=changes,n=len(alarms),
                            alerts=hit,lost_gate=gate_loss,lost_full=full_loss,logical_bytes=need,
                            rate=hit/len(alarms),**m))
                if shift==0:
                    print(name,role,size,'OK',flush=True)
    t=pd.DataFrame(rows)
    assert len(t)==808
    ref=pd.read_csv(DATA/'slot_replay/sweep.csv')
    keys=['pcap','role','source_slots','gate','capacity']
    check=t[(t['shift']==0)&t.source_slots.isin([0,256])].merge(ref,on=keys,validate='one_to_one')
    assert len(check)==28
    for col in ['alerts','lost_gate','lost_full','peak_slots','replacements']:
        assert check[col+'_x'].equals(check[col+'_y'])
    t.to_csv(OUT/'sweep.csv',index=False)
    result=[]
    for (size,gate),g in t.groupby(['source_slots','gate']):
        def pick(p,role,limited):
            a=g[g.pcap.str.startswith(p)&(g.role==role)&((g.capacity>0)==limited)]
            return a.sort_values('shift').reset_index(drop=True)
        f=pick('DDoS','fit',False)
        v=pick('DDoS','validation',False)
        b=pick('Benign','validation',False)
        z=pick('DDoS','validation',True)
        result.append(dict(size=size,gate=gate,fit_peak=f.peak_slots[0],fit_bytes=f.logical_bytes[0],
            min_bytes=f.logical_bytes.min(),max_bytes=f.logical_bytes.max(),fit_alarm_pct=100*f.rate[0],
            val_repl=v.replacements[0],val_alerts=v.alerts[0],val_min=v.alerts.min(),val_max=v.alerts.max(),
            benign=b.alerts[0],benign_min=b.alerts.min(),benign_max=b.alerts.max(),
            same_budget_min=z.alerts.min(),same_budget_max=z.alerts.max()))
    summary=pd.DataFrame(result)
    summary.to_csv(OUT/'summary.csv',index=False)
    print(summary.round(3).to_string(index=False))
    print('808 rows checked, 28 reference rows matched')
if __name__=='__main__':
    main()
