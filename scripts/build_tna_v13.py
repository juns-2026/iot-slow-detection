from pathlib import Path
from collections import defaultdict,Counter
import random,sys,struct,csv,gzip,json,itertools,zlib,socket
root=Path('results/experiment3')
out=Path(sys.argv[1])
def check(ok,m):
    if not ok:raise ValueError(m)
for name in ['admit','admit_stats']:
    tables=json.loads((root/f'tofino/tna_v8_wkO0ip/{name}/pipe/context.json').read_text())['tables']
    t,=[t for t in tables if t['name']=='Classify.choose_slot']
    check([(k['start_bit'],k['bit_width']) for k in t['match_key_fields']]==[(31,1),(0,1),(31,1)],'slice')
    act={a['handle']:a['name'].split('.')[-1] for a in t['actions']}
    entries={tuple(int(k['value'],16) for k in e['match_key_fields_values']):act[e['action_handle']] for e in t['static_entries']}
    check(entries=={(d,g,b):'reuse_active' if d else 'deny_gate' if not g else 'deny_full' if b else 'use_head' for d,g,b in itertools.product(range(2),repeat=3)},name)
    print('V8 context OK',name)
def read(file):
    with gzip.open(root/'slot_test_v1'/file,'rt') as f: return list(csv.DictReader(f))
def key(r):return r['src_ip'],r['src_port'],r['dst_ip'],r['dst_port']
streams=defaultdict(list)
for r in read('slot_test_events.csv.gz'):
    streams[r['source_pcap'],r['segment']].append(r)
pred=read('predictions.csv.gz')
fmt=struct.Struct('!I4sIHIBBHBHI')
data=[]
for case,((pcap,seg),ev) in enumerate(sorted(streams.items()),1):
    ids={}; events=[]; tags={}
    raw=(root/f'bmv2/slot_fifo_v1/case{case}.bin').read_bytes()
    check(len(raw)==len(ev)*fmt.size,'length')
    for r,row in zip(ev,fmt.iter_unpack(raw)):
        seq,ip,epoch,fid,tick,part,idx,c,status,pos,end=row
        now=int(r['timestamp_ns'])
        check((socket.inet_ntoa(ip),fid,tick,part,epoch,idx)==(r['src_ip'],ids.setdefault(key(r),len(ids)),now//5000000000,int(now%5000000000!=0),now//10000000000,zlib.crc32(ip)&255),seq)
        tag,last,prev=tags.get(idx,(None,0,0))
        count=min(65535,1+((prev>>min(16,epoch-last)) if tag==ip else 0))
        check(count==c,'count')
        tags[idx]=(ip,epoch,count)
        events.append((fid,tick,part,count,(status,pos,end),now))
    samples=[(r['group'],ids[key(r)],int(r['first_ns']),int(r['unlimited']),int(r['gate768']),int(r['gate768_status'])) for r in pred if r['segment']==seg and (r['group']=='normal')==pcap.startswith('Benign')]
    data.append((events,samples))
check(sum(len(e) for e,s in data)==30606 and sum(len(s) for e,s in data)==27733,'counts')
def replay(events,mapping,depth,gate,slots):
    directory={}; head=0; busy=[0]*slots; first={}
    for fid,t,p,c,ref,now in events:
        code=mapping[fid]; i=code%depth
        old,slot,end=directory.get(i,(-1,65535,0))
        if end>t and old==code:r=(3,slot,end)
        elif gate and c<2:r=(1,65535,0)
        elif busy[head]>t:r=(2,65535,0)
        elif end>t:r=(4,65535,0)
        else:
            r=(0,head,t+6+p)
            directory[i]=(code,head,r[2])
            busy[head]=r[2];head=(head+1)%slots
        if gate and depth==32768:check(r==ref,'reference')
        first.setdefault(fid,(now,r[0]))
    return first

def write(name,records):
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]),lineterminator='\n')
        w.writeheader();w.writerows(records)
old=root/'tofino/tna_v12_TMg7gA'
with (old/'capacity.csv').open() as f:
    ref={(r['model'],int(r['seed']),r['group']):r for r in csv.DictReader(f)}
check(len({(i&8191,i>>11) for i in range(65536)})==65536,'directory identity')
rows=[]
for gate in [False,True]:
    label='on' if gate else 'off'
    for slots in [1024,1536,2048]:
        if slots>1024:
            src=Path(f'p4/tofino/v12/{label}1024.p4').read_text()
            for a,b,n in [('(1024,',f'({slots},',8),('16w1023',f'16w{slots-1}',1),
                          ('[15:10]','[15:11]',3),('[9:0]','[10:0]',2)]:
                check(src.count(a)==n,a)
                src=src.replace(a,b)
            masks=[(0,63488)] if slots==2048 else [(0,64512),(1024,65024)]
            for target in ('valid_event','valid_slot'):
                token=f'            16w0 &&& 16w64512: {target};'
                check(src.count(token)==1,'parser')
                src=src.replace(token,'\n'.join(f'            16w{v} &&& 16w{m}: {target};' for v,m in masks))
            check(all(any((i&m)==v for v,m in masks)==(i<slots) for i in range(65536)),'mask')
            check(all(((tag<<11|i)>>11,(tag<<11|i)&2047)==(tag,i) for tag in range(32) for i in range(slots)),'packing')
            Path(f'p4/tofino/v13/{label}{slots}.p4').write_text(src)
        for seed in range(-1,10):
            mapping=list(range(32768))
            if seed>=0:random.Random(seed).shuffle(mapping)
            counts=defaultdict(Counter)
            for events,samples in data:
                state=replay(events,mapping,8192,gate,slots)
                for g,fid,ns,u,orig,status in samples:
                    stamp,r=state[fid]
                    check(stamp==ns and r!=3,'first')
                    counts[g].update(dict(n=1,alerts=u*(r==0),gate_loss=u*(r==1),full_loss=u*(r==2),collision_loss=u*(r==4),unlimited=u))
            for g,c in counts.items():
                check(sum(c[k] for k in ['alerts','gate_loss','full_loss','collision_loss'])==c['unlimited'],'loss')
                if slots==1024:check(all(v==int(ref[label+'1024',seed,g][k]) for k,v in c.items()),'v12')
                rows.append(dict(model=label+str(slots),seed=seed,group=g,**c,rate=100*c['alerts']/c['n']))
write('capacity.csv',rows)
summary=[]
for r in rows:
    if r['seed']!=-1:continue
    values=[x['rate'] for x in rows if x['seed']>=0 and x['model']==r['model'] and x['group']==r['group']]
    summary.append(dict(model=r['model'],group=r['group'],original=r['alerts'],n=r['n'],original_pct=r['rate'],mean_pct=sum(values)/10,min_pct=min(values),max_pct=max(values)))
    print(r['model'],r['group'],r['alerts'],r['n'],'mean %.4f%%'%(sum(values)/10))
write('capacity_summary.csv',summary)
