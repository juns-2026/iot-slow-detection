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
with (out/'sensitivity.csv').open('w',newline='') as f:
    w=csv.writer(f,lineterminator='\n')
    w.writerow(['depth','mapping','group','n','alarms','lost_vs_v8','gained_vs_v8','collision_status'])
    for depth in [32768,16384,8192,4096,2048,1024]:
        rates=[]
        for seed in range(-1,10):
            mapping=list(range(32768))
            if seed>=0:random.Random(seed).shuffle(mapping)
            groups=defaultdict(Counter)
            for ev,samples in data:
                directory={};head=0;busy=[0]*768;first={}
                for fid,t,p,c,ref,now in ev:
                    code=mapping[fid]; index=code%depth
                    old,slot,until=directory.get(index,(-1,65535,0))
                    if until>t and old==code:res=(3,slot,until)
                    elif c<2:res=(1,65535,0)
                    elif busy[head]>t:res=(2,65535,0)
                    elif until>t:res=(4,65535,0)
                    else:
                        res=(0,head,t+6+p)
                        directory[index]=(code,head,t+6+p)
                        busy[head]=t+6+p
                        head=(head+1)%768
                    if depth==32768:check(res==ref,'reference')
                    first.setdefault(fid,(now,res[0]))
                for g,fid,ns,unlimited,orig,origstatus in samples:
                    stamp,s=first[fid]
                    check(stamp==ns,'timestamp')
                    alarm=unlimited if s==0 else 0
                    if depth==32768:check((orig,origstatus)==(alarm,s),'original')
                    x=groups[g];x['n']+=1;x['alerts']+=alarm;x['lost']+=orig>alarm;x['gain']+=orig<alarm;x['collision']+=s==4
            for g,x in groups.items():w.writerow([depth,seed,g,*[x[k] for k in ['n','alerts','lost','gain','collision']]])
            rates.append(groups['candidate']['alerts'])
        print(depth,'original order',rates[0],'shuffled range',min(rates[1:]),max(rates[1:]))
src=Path('p4/tofino/v8/admit_stats.p4').read_text()
def sub(s,a,b):
    check(s.count(a)==1,a)
    return s.replace(a,b)
for bits in [13,14]:
    depth=1<<bits
    s=src
    check(s.count('(32768,')==2,'directory size')
    s=s.replace('(32768,',f'({depth},')
    s=sub(s,'            3: valid_event;','            3: valid_event;\n            4: valid_event;')
    s=sub(s,'    bit<16> head_idx;',f'''    bit<16> dir_index; bit<16> packed_old; bit<1> same_id;
    bit<16> head_idx;''')
    s=sub(s,'old=v; v=h.ev.flow_slot;', 'old=v; v=h.ev.fid[15:10] ++ h.ev.flow_slot[9:0];')
    s=sub(s,'                bucket=gate_hash',f'                dir_index=(bit<16>)h.ev.fid[{bits-1}:0];\n                bucket=gate_hash')
    s=sub(s,'old_slot=get_dir_slot.execute(h.ev.fid);','''packed_old=get_dir_slot.execute(dir_index);
                    old_slot=(bit<16>)packed_old[9:0];
                    same_id=0;
                    if (packed_old[15:10]==h.ev.fid[15:10]) { same_id=1; }''')
    s=s.replace('.execute(h.ev.fid);','.execute(dir_index);')
    i=s.index('    table choose_slot {')
    j=s.index('    apply {\n        tm.bypass',i)
    rules='''    action deny_collision() {
        h.ev.result=4; h.ev.flow_slot=65535; h.ev.until_tick=0;
    }
    table choose_slot {
        key = {
            dir_diff[31:31]: exact;
            eligible: exact;
            slot_diff[31:31]: exact;
            same_id: exact;
        }
        actions = { use_head; deny_gate; deny_full; reuse_active; deny_collision; }
        size = 16;
        const default_action = deny_gate();
        const entries = {
'''
    for d,g,b,m in itertools.product(range(2),repeat=4):
        act='reuse_active' if d and m else 'deny_gate' if not g else 'deny_full' if b else 'deny_collision' if d else 'use_head'
        rules+=f'            {(d,g,b,m)}: {act}();\n'
    s=s[:i]+rules+'        }\n    }\n'+s[j:]
    check(s.count('{')==s.count('}') and s.count('.execute(dir_index)')==4,'structure')
    check(len({(fid%depth,fid>>10) for fid in range(32768)})==32768,'identity')
    Path(f'p4/tofino/v10/dir{depth}.p4').write_text(s)
