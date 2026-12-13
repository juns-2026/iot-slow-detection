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
prior=root/'tofino/tna_v10_MxxWo9'
with (prior/'sensitivity.csv').open() as f:
    baseline={(int(r['depth']),int(r['mapping']),r['group']):tuple(int(r[k]) for k in ('n','alarms','collision_status')) for r in csv.DictReader(f)}

def replay(events,mapping,depth,gate):
    directory={}; head=0; busy=[0]*768; first={}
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
            busy[head]=r[2];head=(head+1)%768
        if gate and depth==32768:check(r==ref,'reference')
        first.setdefault(fid,(now,r[0]))
    return first

rows=[]
for depth in [32768,16384,8192,4096,2048]:
    for seed in range(-1,10):
        mapping=list(range(32768))
        if seed>=0:random.Random(seed).shuffle(mapping)
        groups=defaultdict(Counter)
        for events,samples in data:
            off,on=[replay(events,mapping,depth,g) for g in (False,True)]
            for g,fid,ns,u,orig,status in samples:
                check(off[fid][0]==on[fid][0]==ns,'time')
                a,b=off[fid][1],on[fid][1]
                x,y=int(u and a==0),int(u and b==0)
                if depth==32768:check((y,b)==(orig,status),'gate768')
                c=groups[g]
                c.update(dict(n=1,unlimited=u,off=x,on=y,withdrawn=x>y,added=y>x,
                    off_full=u*(a==2),off_collision=u*(a==4),on_gate=u*(b==1),
                    on_full=u*(b==2),on_collision=u*(b==4),collisions=b==4))
        for g,c in groups.items():
            check((c['n'],c['on'],c['collisions'])==baseline[depth,seed,g],'v10')
            check(c['on']-c['off']==c['added']-c['withdrawn'],'pairs')
            for k in ['on','off']:
                check(c[k]+sum(v for j,v in c.items() if j.startswith(k+'_'))==c['unlimited'],'loss')
            rows.append(dict(depth=depth,seed=seed,group=g,**c,delta_pp=100*(c['on']-c['off'])/c['n']))
def write(name,records):
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]),lineterminator='\n')
        w.writeheader();w.writerows(records)
write('pairs.csv',rows)
summary=[]
for r in rows:
    if r['seed']!=-1:continue
    s=[x for x in rows if x['seed']>=0 and (x['depth'],x['group'])==(r['depth'],r['group'])]
    d=[x['delta_pp'] for x in s]
    avg=lambda k:100*sum(x[k] for x in s)/len(s)/r['n']
    summary.append(dict(depth=r['depth'],group=r['group'],n=r['n'],original_off=r['off'],original_on=r['on'],
                        off_pct=avg('off'),on_pct=avg('on'),mean_pp=sum(d)/len(d),min_pp=min(d),max_pp=max(d)))
    print(r['depth'],r['group'],r['off'],r['on'],'mean change %.4f pp'%(sum(d)/len(d)))
write('summary_pairs.csv',summary)
print('V10 matched',len(rows))
for depth in (8192,16384):
    src=Path(f'p4/tofino/v10/dir{depth}.p4').read_text()
    def cut(a,b,new=''):
        global src
        i=src.index(a);j=src.index(b,i)
        src=src[:i]+new+src[j:]
    cut('    Hash<bit<32>>(HashAlgorithm_t.CRC32) gate_hash;', '    bit<32> begin_us;')
    src=src.replace('    bit<1> eligible;','')
    cut('    action mark_gate','    action use_head')
    cut('    action deny_gate','    action deny_full')
    table="""    table choose_slot {
        key = {
            dir_diff[31:31]: exact;
            slot_diff[31:31]: exact;
            same_id: exact;
        }
        actions = { use_head; deny_full; reuse_active; deny_collision; }
        size = 8;
        const default_action = deny_full();
        const entries = {
"""
    for d,b,m in itertools.product(range(2),repeat=3):
        a='reuse_active' if d and m else 'deny_full' if b else 'deny_collision' if d else 'use_head'
        check(f'({d}, 1, {b}, {m}): {a}();' in src,'gate=1 mismatch')
        table+=f'            ({d}, {b}, {m}): {a}();\n'
    cut('    table choose_slot {','    apply {\n        tm.bypass',table+'        }\n    }\n')
    cut('                bucket=gate_hash.get','                    head_idx=get_cursor.execute','                if (h.ev.op==2) {\n')
    src=src.replace('                    gate_bit.apply();\n','')
    check(src.count('{')==src.count('}') and not any(k in src for k in ('carry','eligible','gate_hash','bucket','source_addr','deny_gate')),'source')
    Path(f'p4/tofino/v11/no{depth}.p4').write_text(src)
