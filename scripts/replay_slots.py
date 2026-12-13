"""SYN event replay. Exact-key pooled flow slots; optional direct-mapped source table."""
from collections import Counter, deque
from pathlib import Path
from socket import inet_aton
from zlib import crc32
import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

DATA = Path("results/experiment3")
OUT = DATA / "slot_replay"
NS = 10**9
KEY = ["src_ip","src_port","dst_ip","dst_port"]
FEATURES = ("packet_count frame_bytes_total min_frame_bytes max_frame_bytes duration_ns "
            "iat_mean_us syn_count ack_count fin_count rst_count protocol_id").split()
CAPS = [0,32,64,128,256,512,576,704,711,724,768,832,1024,1088,1536,1600,2048,2112,2238,2250,4096]


def with_counts(events, size):
    table = {}
    collisions = 0
    stream = []
    for now, key, deadline, scored in events:
        src = key[0]
        slot = crc32(inet_aton(src)) % size if size else src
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


def main():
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
        for size in [0,256]:
            stream,collisions=with_counts(events,size)
            for gate in ([1,2,4,8,16] if size==0 else [2,4,8,16]):
                for cap in CAPS if gate in (1,2) else [0,256,512,1024,2048,4096]:
                    metrics,status=simulate(stream,start,end,gate,cap,len(frame))
                    if gate==1 and cap==0:
                        for field,val in metrics.items():
                            if hasattr(ref,field):
                                assert getattr(ref,field)==val,(field,val,getattr(ref,field))
                        assert not status.any()
                        checks.append(dict(pcap=name,role=role,events=len(data),matched=len(frame),**metrics))
                    kept,gated,blocked=np.bincount(status[alarms],minlength=3)
                    ids=dict(pcap=name,role=role,source_slots=size,gate=gate,capacity=cap)
                    rows.append(dict(**ids,**metrics,replacements=collisions,n=len(frame),
                        baseline=int(alarms.sum()),alerts=kept,lost_gate=gated,lost_full=blocked,
                        rate=kept/len(frame),denied_gate=int((status==1).sum()),denied_full=int((status==2).sum())))
                    if label and size==256 and gate==2:
                        for dst,idx in frame.groupby("dst_ip").indices.items():
                            hit,lo,hi=np.bincount(status[idx][alarms[idx]],minlength=3)
                            targets.append(dict(**ids,dst=dst,n=len(idx),alerts=hit,lost_gate=lo,lost_full=hi))
        print(name,role,"OK",len(frame),flush=True)
    for filename,records in [('sweep',rows),('targets',targets),('checks',checks)]:
        pd.DataFrame(records).to_csv(OUT/(filename+'.csv'),index=False)


if __name__=="__main__":
    main()
