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
def pick(a,b,x,y):
    # Prefer a live match, then an expired way. When both are busy return way 0.
    return 0 if a and x else 1 if b and y else int(a and not b)
truth={k:pick(*k) for k in itertools.product(range(2),repeat=4)}
check(len({(fid%4096,fid>>11) for fid in range(65536)})==65536,'tag')
def simulate(events,mapping,sets,ways,gate):
    table={};busy=[0]*1536;head=0;first={}
    for fid,t,p,c,_,now in events:
        code=mapping[fid];index=code%sets
        cells=table.setdefault(index,[(-1,65535,0)]*ways)
        if ways==2:
            (f0,s0,e0),(f1,s1,e1)=cells
            w=truth[e0>t,e1>t,f0==code,f1==code]
        else:w=0
        old,slot,end=cells[w]
        if end>t and old==code:r=3
        elif gate and c<2:r=1
        elif busy[head]>t:r=2
        elif end>t:r=4
        else:r=0
        if ways==2:
            matches=[i for i,(f,_,e) in enumerate(cells) if e>t and f==code]
            free=[i for i,(_,_,e) in enumerate(cells) if e<=t]
            expected=3 if matches else 1 if gate and c<2 else 2 if busy[head]>t else 0 if free else 4
            check(expected==r and (not matches or matches==[w]) and (r!=0 or w==free[0]),'way')
        if r==0:
            busy[head]=t+6+p
            cells[w]=(code,head,busy[head]);head=(head+1)%1536
        first.setdefault(fid,(now,r))
    return first
def write(name,rows):
    with (out/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n')
        w.writeheader();w.writerows(rows)
with (root/'tofino/tna_v13_LYYjE3/capacity.csv').open() as f:
    ref={(r['model'],int(r['seed']),r['group']):r for r in csv.DictReader(f)}
rows=[]
for gate in (False,True):
    label='on' if gate else 'off'
    for seed in range(-1,10):
        mapping=list(range(32768))
        if seed>=0:random.Random(seed).shuffle(mapping)
        base={}
        for kind,sets,ways in [('direct',8192,1),('dual',4096,2),('wide',16384,1),('ideal',32768,1)]:
            counts=defaultdict(Counter)
            for j,(events,samples) in enumerate(data):
                state=simulate(events,mapping,sets,ways,gate)
                for g,fid,ns,u,_,_ in samples:
                    stamp,r=state[fid];check(stamp==ns and r!=3,'first')
                    y=u*(r==0)
                    if kind=='direct':base[j,fid]=y
                    x=base[j,fid]
                    counts[g].update(dict(n=1,alerts=y,gate_loss=u*(r==1),full_loss=u*(r==2),collision_loss=u*(r==4),unlimited=u,added=y>x,withdrawn=x>y))
            for g,c in counts.items():
                prev=ref[label+'1536',seed,g]
                if kind=='direct':check(all(int(prev[k])==c[k] for k in ('n','alerts','gate_loss','full_loss','collision_loss','unlimited')),'V13')
                check(c['alerts']-int(prev['alerts'])==c['added']-c['withdrawn'],'paired')
                check(c['alerts']+c['gate_loss']+c['full_loss']+c['collision_loss']==c['unlimited'],'loss')
                rows.append(dict(model=label+'_'+kind,seed=seed,group=g,sets=sets,ways=ways,**c,pct=100*c['alerts']/c['n']))
write('paired.csv',rows)
from statistics import mean
summary=[]
for r in rows:
    if r['seed']!=-1:continue
    z=[x for x in rows if x['model']==r['model'] and x['group']==r['group'] and x['seed']>=0]
    result=dict(model=r['model'],group=r['group'],n=r['n'],original_alerts=r['alerts'],min_pct=min(x['pct'] for x in z),max_pct=max(x['pct'] for x in z))
    result.update({'mean_'+k:mean(x[k] for x in z) for k in ('pct','alerts','gate_loss','full_loss','collision_loss','added','withdrawn')})
    summary.append(result)
    if r['group']=='candidate':print(r['model'],result['mean_pct'],result['mean_collision_loss'],flush=True)
write('directory.csv',summary)
def generate():
    for label in ('off','on'):
        s=Path(f'p4/tofino/v13/{label}1536.p4').read_text()
        def change(a,b,n=1):
            nonlocal s
            check(s.count(a)==n,a)
            s=s.replace(a,b)
        def save(kind):
            check(s.count('{')==s.count('}') and 'size = 8192;' in s,'syntax')
            Path(f'p4/tofino/v14/{label}_{kind}.p4').write_text(s)
        original=s
        for kind,N,bits in [('wide',16384,14),('ideal',32768,15),('dual',4096,12)]:
            s=original
            change('(8192,',f'({N},',2)
            change('h.ev.fid[12:0]',f'h.ev.fid[{bits-1}:0]')
            if kind!='dual':
                save(kind);continue
            i=s.index('    Register<bit<16>,bit<16>>(4096,16w0) fifo_dir_slot;')
            j=s.index('\n    };',s.index('set_dir_time =',i))+7
            regs=s[i:j]
            change(regs,regs+'\n'+regs.replace('dir_slot','dir_slot_b').replace('dir_time','dir_time_b')+'\n')
            change('    bit<32> proposed;',"""    bit<32> proposed;
    bit<16> word_a; bit<16> word_b;
    bit<32> end_a; bit<32> end_b;
    bit<32> diff_a; bit<32> diff_b;
    bit<1> match_a; bit<1> match_b;""")
            i=s.index('    action time_deltas()')
            j=s.index('    table time_math',i)
            block="""    action time_deltas() {
        diff_a=h.ev.tick-end_a;
        diff_b=h.ev.tick-end_b;
        slot_diff=h.ev.tick-busy_until;
    }
    action select_a() {
        old_slot=(bit<16>)word_a[10:0]; old_until=end_a;
        dir_diff=diff_a; same_id=match_a; h.ev.reserved_hi=0;
    }
    action select_b() {
        old_slot=(bit<16>)word_b[10:0]; old_until=end_b;
        dir_diff=diff_b; same_id=match_b; h.ev.reserved_hi=1;
    }
    table select_way {
        key = {
            diff_a[31:31]: exact;
            diff_b[31:31]: exact;
            match_a: exact;
            match_b: exact;
        }
        actions = { select_a; select_b; }
        size = 16;
        const default_action = select_a();
        const entries = {
"""
            for k,v in truth.items():
                block+=f"            {k}: select_{'ab'[v]}();\n"
            s=s[:i]+block+'        }\n    }\n'+s[j:]
            i=s.index('                    packed_old=get_dir_slot')
            j=s.index('                    time_math.apply();',i)+len('                    time_math.apply();')
            s=s[:i]+"""                    word_a=get_dir_slot.execute(dir_index);
                    word_b=get_dir_slot_b.execute(dir_index);
                    end_a=get_dir_time.execute(dir_index);
                    end_b=get_dir_time_b.execute(dir_index);
                    match_a=0; match_b=0;
                    if (word_a[15:11]==h.ev.fid[15:11]) { match_a=1; }
                    if (word_b[15:11]==h.ev.fid[15:11]) { match_b=1; }
                    time_math.apply();
                    select_way.apply();"""+s[j:]
            change('bit<16> packed_old; ','')
            change('                    set_dir_slot.execute(dir_index);\n                    set_dir_time.execute(dir_index);',"""                    if (h.ev.reserved_hi[0:0]==1) {
                        set_dir_slot_b.execute(dir_index);
                        set_dir_time_b.execute(dir_index);
                    } else {
                        set_dir_slot.execute(dir_index);
                        set_dir_time.execute(dir_index);
                    }""")
            save(kind)
generate()
