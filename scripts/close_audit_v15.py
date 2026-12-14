"""Unlimited exact-key occupancy diagnostic, with no changes to scoring."""
from pathlib import Path
import csv,gzip,heapq,sys,zipfile,tempfile
from datetime import datetime
from collections import defaultdict,Counter
from replay_slots import with_counts,KEY,NS
root=Path("results/experiment3")
base=root/"slot_test_v1"
step=5*NS
def require(ok,what):
    if not ok:raise ValueError(what)
def replay(trace,gate,policy,start,end):
    active={};heap=[];stats=Counter();last=start;area=0
    for t,i,kind,count in trace+[(end,-1,'end',0)]:
        while heap and heap[0][0]<=t:
            expiry,k=heapq.heappop(heap)
            if k not in active or active[k][0]!=expiry:continue
            area+=(expiry-last)*len(active);last=expiry
            del active[k]
        area+=(t-last)*len(active);last=t
        if kind=='syn':
            if i in active:stats['repeat_syn']+=1
            elif gate and count<2:stats['gate_denied_events']+=1
            else:
                expiry=((t+step-1)//step+6)*step
                active[i]=[expiry,0];heapq.heappush(heap,(expiry,i))
                stats['allocations']+=1;stats['peak_slots']=max(stats['peak_slots'],len(active))
        elif i in active and policy!='fixed':
            if kind=='rst':stats['rst_release']+=1;del active[i]
            elif policy=='both' and kind in ('fin1','fin2'):
                active[i][1]|=int(kind[-1])
                if active[i][1]==3:stats['fin_release']+=1;del active[i]
    return {k:stats[k] for k in ('peak_slots','allocations','repeat_syn','gate_denied_events','rst_release','fin_release')}|dict(mean_slots=round(area/(end-start),5))
def main():
    from probe_slow_connections import packets,reverse
    from datetime import timezone
    with open('records/pcap_time_split_draft.csv',encoding='utf-8-sig') as f:plan=list(csv.DictReader(f))
    with open(base/'occupancy.csv') as f:ref={(x['pcap'],x['segment'],x['method']):x for x in csv.DictReader(f)}
    groups=defaultdict(list)
    with gzip.open(base/'slot_test_events.csv.gz','rt') as f:
        for x in csv.DictReader(f):
            key=tuple(int(x[k]) if k.endswith('port') else x[k] for k in KEY)
            groups[x['source_pcap'],x['segment']].append((int(x['timestamp_ns']),key,0,0))
    require(sorted(map(len,groups.values()))==[1648,4887,24071],'events')
    out=Path(tempfile.mkdtemp(prefix='close_v15_',dir=root));summary=[]
    with gzip.open(out/'trace.csv.gz','wt',newline='') as f:
        w=csv.writer(f,lineterminator='\n');w.writerow(['case','ns','fid','event','count'])
        for case,((name,seg),ev) in enumerate(sorted(groups.items()),1):
            row=sorted([r for r in plan if r['source_pcap']==name and r['split']=='test'],key=lambda r:r['start_utc_inclusive'])[int(seg)-1]
            start,end=[int(datetime.fromisoformat(row[k]).timestamp())*NS for k in ['start_utc_inclusive','end_utc_exclusive']]
            stream,_=with_counts(ev,256);ids={};trace=[];j=0
            print(name,seg,flush=True)
            for num,(t,key,flags,payload) in enumerate(packets(Path('data/cic_iot_2023/raw/pcap')/name,start,end),1):
                if num%200000==0:print('TCP',num,flush=True)
                if flags&2 and not flags&16:
                    require(j<len(ev) and ev[j][:2]==(t,key),'SYN order')
                    trace.append((t,ids.setdefault(key,len(ids)),'syn',stream[j][-1]));j+=1
                if flags&5:
                    for k,reason in [(key,'fin1'),(reverse(key),'fin2')]:
                        if k in ids:trace.append((t,ids[k],'rst' if flags&4 else reason,0))
            require(j==len(ev),'missing requests')
            w.writerows((case,*x) for x in trace)
            for gate in [False,True]:
                expected=ref[name,seg,'gate_unlimited' if gate else 'unlimited']
                for policy in ['fixed','rst','both']:
                    result=replay(trace,gate,policy,start,end)
                    require(sum(result[k] for k in ['allocations','repeat_syn','gate_denied_events'])==j,'events')
                    if policy=='fixed':
                        for k in ['allocations','repeat_syn','gate_denied_events','peak_slots']:
                            require(result[k]==int(expected[k]),(name,seg,k,result[k],expected[k]))
                    print(gate,policy,result,flush=True)
                    summary.append(dict(case=case,pcap=name,segment=seg,start=start,end=end,gate=int(gate),policy=policy,**result))
    with (out/'summary.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(summary[0]),lineterminator='\n');w.writeheader();w.writerows(summary)
    index=Path('records/experiment_index.md')
    if index.exists() and 'close_audit_v15.md' not in index.read_text():
        with index.open('a') as f:f.write('\n\n### 实验三 · V15 关闭事件核查\n\n[方法说明](close_audit_v15.md) · 结果见 results/experiment3/close_v15_*/summary.csv\n')
    path=Path('experiment3_'+out.name+'_review.zip')
    with zipfile.ZipFile(path,'w',8) as z:
        for p in [*out.glob('*'),Path(__file__).relative_to(Path.cwd()) if Path(__file__).is_absolute() else Path(__file__),Path('records/close_audit_v15.md')]:z.write(p)
    print('请回传',path.resolve())
if __name__=='__main__':main()
