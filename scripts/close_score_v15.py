"""Fixed tree, exact-key allocator diagnostic. Close packet precedes the early vote."""
from slot_test_v1 import DATA,FEATURES,KEY,NS,regression
from pathlib import Path
from collections import defaultdict
import pandas as pd
import numpy as np
import csv,heapq,sys,zipfile,tempfile
source=DATA/'close_v15_e5l8zikv'
step=5*NS
def pool(trace,gate,policy,cap,fifo):
    active={};heap=[];head=0;used=set();first={};blocked=0
    def release(i):
        used.remove(active.pop(i)[2])
    for t,i,event,c in trace:
        while heap and heap[0][0]<=t:
            expiry,k=heapq.heappop(heap)
            if k in active and active[k][0]==expiry:release(k)
        if event=='syn':
            if i in active:continue
            if gate and c<2:first.setdefault(i,1);continue
            if (head in used if fifo else len(active)>=cap):
                if len(active)<cap:blocked+=1
                first.setdefault(i,2);continue
            first.setdefault(i,0)
            until=((t+step-1)//step+6)*step
            token=head if fifo else i
            used.add(token);active[i]=[until,0,token]
            head=(head+1)%cap;heapq.heappush(heap,(until,i))
        elif i in active and policy!='fixed':
            if event=='rst':release(i)
            elif policy=='both':
                active[i][1]|=int(event[-1])
                if active[i][1]==3:release(i)
    return first,blocked

def rescore(name,start,end,df,expected):
    from build_experiment3_paired_features import Prefix,RAW,RawPcapReader,dpkt
    from contextlib import closing
    from socket import inet_ntoa
    lookup={tuple(k):j for j,k in enumerate(df[KEY].itertuples(index=False,name=None))}
    assert len(lookup)==len(df)
    starts=df.first_ns.tolist();prefix={};stopped=set();fin=defaultdict(int);times={};events=0
    with closing(RawPcapReader(str(RAW/name))) as reader:
        assert reader.linktype==1
        for raw,m in reader:
            t=int(m.sec)*NS+int(m.usec)*(1 if reader.nano else 1000)
            if not start<=t<end:continue
            try:ip=dpkt.ethernet.Ethernet(raw).data
            except (dpkt.UnpackError,ValueError):continue
            if not isinstance(ip,dpkt.ip.IP) or ip.mf or ip.offset or not isinstance(ip.data,dpkt.tcp.TCP):continue
            tcp=ip.data;flags=tcp.flags
            k=(inet_ntoa(ip.src),tcp.sport,inet_ntoa(ip.dst),tcp.dport)
            j=lookup.get(k)
            if flags&2 and not flags&16:
                events+=1
                if j is not None and j not in prefix:
                    assert t==starts[j]
                    prefix[j]=Prefix(t,int(df.decision_ns.iloc[j]))
            if j in prefix:
                p=prefix[j];p.add(t,m.wirelen,flags)
            if flags&5:
                for idx,side in [(j,1),(lookup.get((k[2],k[3],k[0],k[1])),2)]:
                    if idx not in prefix or t>=prefix[idx].deadline:continue
                    if flags&1:fin[idx]|=side
                    for policy in ('rst','both'):
                        if (idx,policy) in stopped:continue
                        if flags&4 or (policy=='both' and fin[idx]==3):
                            stopped.add((idx,policy));times[idx,policy]=(t,prefix[idx].features())
    assert events==expected and len(prefix)==len(df)
    old=np.array([prefix[i].features() for i in range(len(df))])
    np.testing.assert_allclose(old,df[FEATURES].values,rtol=1e-12,atol=1e-9)
    for policy in ['fixed','rst','both']:
        x=old.copy();early=np.zeros(len(df),dtype=int)
        for (i,pol),(t,values) in times.items():
            if policy==pol:x[i]=values;early[i]=1
        yield policy,x,early

def main(screen):
    assert __debug__
    trace=pd.read_csv(source/'trace.csv.gz')
    meta=pd.read_csv(source/'summary.csv')
    pred=pd.read_csv(DATA/'slot_test_v1/predictions.csv.gz')
    ev=pd.read_csv(DATA/'slot_test_v1/slot_test_events.csv.gz')
    model,_=regression()
    rows=[];detail=[]
    for case in (1,2,3):
        r=meta[meta.case==case].iloc[0]
        name=r.pcap
        df=pred[(pred.segment==r.segment)&((pred.group=='normal')==(case==1))].reset_index(drop=True)
        events=ev[(ev.source_pcap==name)&(ev.segment==r.segment)]
        seq=list(trace[trace.case==case].iloc[:,1:].itertuples(index=False,name=None))
        ids={};syn=[(t,ids.setdefault(tuple(k),len(ids))) for t,*k in events[['timestamp_ns']+KEY].itertuples(index=False,name=None)]
        assert syn==[(t,i) for t,i,e,c in seq if e=='syn']
        fids=[ids[tuple(k)] for k in df[KEY].itertuples(index=False,name=None)]
        print('case',case,name,len(df),flush=True)
        policies=[(p,None,None) for p in ['fixed','rst','both']] if screen else rescore(name,int(r.start),int(r.end),df,len(syn))
        for p,x,early in policies:
            if not screen:
                vote=model.predict(pd.DataFrame(x,columns=FEATURES)).astype(int)
                if p=='fixed':assert np.array_equal(vote,df.unlimited)
                detail.extend((case,i,g,p,a,b) for i,g,a,b in zip(fids,df.group,early,vote))
            for gate in [0,1]:
                for cap in (768,1024,1536):
                    for fifo in [True,False]:
                        state,blocked=pool(seq,gate,p,cap,fifo)
                        st=np.array([state[i] for i in fids])
                        if gate and p=='fixed' and cap==768:assert np.array_equal(st,df.gate768_status)
                        for g,sub in df.groupby('group'):
                            idx=sub.index;ok=st[idx]==0
                            row=dict(case=case,group=g,policy=p,gate=gate,slots=cap,allocator='fifo' if fifo else 'pool',n=len(idx),admitted=int(ok.sum()),gate_denied=int((st[idx]==1).sum()),capacity_denied=int((st[idx]==2).sum()),segment_busy_head_with_free=blocked)
                            if not screen:
                                a=vote[idx]*ok;b=sub.unlimited.to_numpy()*ok
                                row.update(early=int(early[idx][ok].sum()),alerts=int(a.sum()),rate_pct=100*a.mean(),vote_added=int((a>b).sum()),vote_lost=int((a<b).sum()))
                            rows.append(row)
    table=pd.DataFrame(rows)
    print(table[(table.group=='candidate')&(table.gate==1)&(table.slots==1024)].to_string(index=False))
    if screen:return
    out=Path(tempfile.mkdtemp(prefix='score_v15_',dir=DATA))
    table.to_csv(out/'scores.csv',index=False)
    pd.DataFrame(detail,columns=['case','fid','group','policy','early','vote']).to_csv(out/'votes.csv.gz',index=False)
    path=Path('experiment3_'+out.name+'_review.zip')
    with zipfile.ZipFile(path,'w',8) as z:
        for item in out.iterdir():z.write(item,Path('results/experiment3')/out.name/item.name)
        z.write('scripts/close_score_v15.py')
    index=Path('records/experiment_index.md')
    if index.exists() and 'close_score_v15.md' not in index.read_text():
        with index.open('a') as f:print('','### 实验三 · [提前回收与重新评分](close_score_v15.md)',sep=chr(10),file=f)
    print('请回传',path.resolve())
if __name__=='__main__':main('--screen' in sys.argv)
