"""Frozen 39 KiB comparison, separate train-validation regression and held-out evaluation."""
from pathlib import Path
from contextlib import closing
from socket import inet_ntoa
import sys
import pandas as pd
import numpy as np
from replay_slots import DATA, KEY, NS, FEATURES, simulate, with_counts, DecisionTreeClassifier

OUT = DATA/'slot_test_v1'
NAMES = ['BenignTraffic.pcap','DDoS-SlowLoris.pcap']
MODES = [('unlimited',0,1,0), ('all832',0,1,832), ('gate_unlimited',256,2,0), ('gate768',256,2,768)]

def decision(t,start):
    return start+((t-start+35*NS-1)//(5*NS))*5*NS

def score(model,start,end,table,events):
    assert len(table) and not table.duplicated(KEY).any()
    table=table.reset_index(drop=True).copy()
    alarms=model.predict(table[FEATURES]).astype(bool)
    lookup={tuple(r[:4]):(i,r[4],r[5]) for i,r in enumerate(
        table[KEY+['first_ns','decision_ns']].itertuples(index=False,name=None))}
    replay=[]
    prev=start
    for t,key in events:
        assert prev<=t<end
        prev=t
        deadline=decision(t,start)
        idx=-1
        if key in lookup:
            idx,first,when=lookup.pop(key)
            assert first==t and when==deadline and when<end
        replay.append((t,key,deadline,idx))
    assert not lookup
    occupancy=[]
    for name,size,threshold,cap in MODES:
        stream,repl=with_counts(replay,size)
        m,status=simulate(stream,start,end,threshold,cap,len(table))
        table[name]=((status==0)&alarms).astype(int)
        table[name+'_status']=status
        occupancy.append(dict(method=name,events=len(events),replacements=repl,**m))
        assert table[name].sum()+np.count_nonzero(status[alarms])==alarms.sum()
    return table,occupancy

def regression():
    p=pd.concat([pd.read_csv(DATA/'paired'/(Path(n).stem+'_paired.csv')) for n in NAMES])
    fit=p[p.role=='fit']
    assert len(fit)==88666
    model=DecisionTreeClassifier(max_depth=5,class_weight='balanced',random_state=42).fit(fit[FEATURES],fit.label)
    plan=pd.read_csv('records/pcap_time_split_draft.csv')
    raw=pd.read_csv(DATA/'slot_workload/slot_events.csv.gz')
    for label,name in enumerate(NAMES):
        row,=plan[(plan.source_pcap==name)&(plan.split=='train')].itertuples()
        start,end=[pd.Timestamp(x).value for x in [row.start_utc_inclusive,row.end_utc_exclusive]]
        start+=(end-start)*4//5
        r=raw[(raw.source_pcap==name)&(raw.role=='validation')]
        events=[(t,tuple(k)) for t,*k in r[['timestamp_ns']+KEY].itertuples(index=False,name=None)]
        v=p[(p.role=='validation')&(p.label==label)]
        a,_=score(model,start,end,v,events)
        counts=[int(a[m].sum()) for m,*_ in MODES]
        assert counts==[[36,36,6,6],[9885,9885,9870,9870]][label]
        print('内部验证复现通过',name,len(a),counts,flush=True)
    return model,plan

def run():
    if not __debug__:
        raise RuntimeError('请关闭 Python 优化模式以启用核查')
    model,plan=regression()
    if sys.argv[1:]==['--check']:
        return
    if sys.argv[1:]:
        raise SystemExit('只接受 --check 或不加参数')
    from build_experiment3_paired_features import Prefix, read_db, RawPcapReader, dpkt, RAW
    frames_expected=[902086,434760,188355]
    tables,loads,coverage=[],[],[]
    for label,name in enumerate(NAMES):
        rows=plan[(plan.source_pcap==name)&(plan.split=='test')].sort_values('start_utc_inclusive')
        assert len(rows)==1+label
        segments=[]
        for j,r in enumerate(rows.itertuples(),1):
            a,b=r.start_utc_inclusive,r.end_utc_exclusive
            start,end=pd.Timestamp(a).value,pd.Timestamp(b).value
            with read_db('reviewed_flows.sqlite') as db:
                records=db.execute("""SELECT src_ip,src_port,dst_ip,dst_port,protocol FROM reviewed_flows
                WHERE split='test' AND source_pcap=? AND start_utc=? AND end_utc=?""",(name,a,b)).fetchall()
            assert len(records)==[32565,22965,1050][label+j-1]
            groups={tuple(x[:4]):('candidate' if label else 'normal') for x in records if x[4]=='TCP'}
            assert len(groups)==sum(x[4]=='TCP' for x in records)
            if label:
                involved={ip for s,_,d,_ in groups for ip in (s,d)}
                with read_db('DDoS-SlowLoris.sqlite') as db:
                    for k in db.execute("""SELECT src_ip,src_port,dst_ip,dst_port FROM flows
                        WHERE split='test' AND start_utc=? AND end_utc=? AND protocol='TCP'""",(a,b)):
                        if k[0] not in involved and k[2] not in involved:
                            assert k not in groups
                            groups[k]='background'
            assert int(r.frame_count)==frames_expected[label+j-1]
            segments.append(dict(start=start,end=end,groups=groups,events=[],prefix={},seen=set(),
                                 count=0,expected=int(r.frame_count),prev=start,segment=j))
        print('读取',name,flush=True)
        with closing(RawPcapReader(str(RAW/name))) as reader:
            assert reader.linktype==1
            for i,(raw,meta) in enumerate(reader,1):
                if i%250000==0:
                    print(f'{name} 已扫描 {i:,} 帧',flush=True)
                t=int(meta.sec)*NS+int(meta.usec)*(1 if reader.nano else 1000)
                seg=segments[-1] if t>=segments[-1]['start'] else segments[0]
                if not seg['start']<=t<seg['end']:
                    continue
                seg['count']+=1
                assert t>=seg['prev']
                seg['prev']=t
                try:
                    ip=dpkt.ethernet.Ethernet(raw).data
                except (dpkt.UnpackError,ValueError):
                    continue
                if not isinstance(ip,dpkt.ip.IP) or ip.mf or ip.offset or not isinstance(ip.data,dpkt.tcp.TCP):
                    continue
                tcp=ip.data
                k=(inet_ntoa(ip.src),tcp.sport,inet_ntoa(ip.dst),tcp.dport)
                if tcp.flags&2 and not tcp.flags&16:
                    seg['events'].append((t,k))
                    if k in seg['groups'] and k not in seg['seen']:
                        seg['seen'].add(k)
                        deadline=decision(t,seg['start'])
                        if deadline<seg['end']:
                            seg['prefix'][k]=Prefix(t,deadline)
                if k in seg['prefix']:
                    seg['prefix'][k].add(t,meta.wirelen,tcp.flags)
        for seg in segments:
            assert seg['count']==seg['expected']
            groups=seg['groups']
            for group in sorted(set(groups.values())):
                keys={k for k,v in groups.items() if v==group}
                observed=len(keys.intersection(seg['prefix']))
                missing=len(keys-seg['seen'])
                coverage.append(dict(group=group,segment=seg['segment'],tcp=len(keys),observed=observed,
                                     no_syn=missing,near_end=len(keys)-missing-observed))
            df=pd.DataFrame([[groups[k],seg['segment'],*k,x.first,x.deadline,*x.features()]
                for k,x in seg['prefix'].items()],columns=['group','segment',*KEY,'first_ns','decision_ns',*FEATURES])
            table,load=score(model,seg['start'],seg['end'],df,seg['events'])
            tables.append(table)
            loads.extend(dict(pcap=name,segment=seg['segment'],frames=seg['count'],**m) for m in load)
            print('帧数与事件关联通过',name,seg['segment'],seg['count'],len(df),flush=True)
    allrows=pd.concat(tables,ignore_index=True)
    report=[]
    for group,g in allrows.groupby('group'):
        for segment,x in [('all',g),*g.groupby('segment')]:
            for m,*_ in MODES:
                hit=int(x[m].sum())
                lost=x.loc[x.unlimited==1,m+'_status']
                report.append(dict(group=group,segment=segment,method=m,n=len(x),alerts=hit,
                    rate_pct=round(100*hit/len(x),4),lost_gate=int((lost==1).sum()),lost_full=int((lost==2).sum())))
    OUT.mkdir(exist_ok=True)
    for filename,x in [('coverage.csv',pd.DataFrame(coverage)),('summary.csv',pd.DataFrame(report)),
                       ('occupancy.csv',pd.DataFrame(loads)),('predictions.csv.gz',allrows)]:
        tmp=OUT/('tmp_'+filename)
        x.to_csv(tmp,index=False,lineterminator='\n')
        tmp.replace(OUT/filename)
        if filename in ('coverage.csv','summary.csv'):
            print(x.to_string(index=False))
    print('已保存',OUT)
if __name__=='__main__':
    run()
