from pathlib import Path
import csv,gzip,json,hashlib,itertools,bisect
root=Path('results/experiment3')
out=Path('p4/tofino/v3')
src=Path('p4/tofino/v2/encoded_us.p4').read_text()
ctx=root/'tofino/tna_v2_stZTFR/encoded_us/pipe/context.json'
tables={t['name'].split('.')[-1]:t for t in json.loads(ctx.read_text())['tables']}
def ensure(x,msg):
    if not x:raise ValueError(msg)
def fields(name):
    return [(k['start_bit'],k['bit_width']) for k in tables[name]['match_key_fields']]
ensure(fields('bin_duration')==[(0,32)] and fields('iat_code')==[(31,1)]*5 and fields('dt')==[(0,8)]*7,'key fields')
def entries(name):
    for e in tables[name]['static_entries']:
        keys=e['match_key_fields_values']
        yield tuple(int(k['value'],16) for k in keys),tuple(int(k.get('mask','0xffffffff'),16) for k in keys),tuple(int(a['value'],16) for a in e['action_parameters_values'])
cuts={k[0]:v for k,m,v in entries('thresholds')}
ensure(set(cuts)==set(range(1,3457)),'cuts')
for n,thresholds in cuts.items():
    ref=tuple(min(35000000,(x*(n-1)-(i>=3))//65536000) for i,x in enumerate([663887904000,808099872000,3475516032000,97190424576000,232988336128000]))
    ensure(thresholds==((35000000,)*5 if n==1 else ref),n)
iat={k:v[0] for k,m,v in entries('iat_code')}
ensure(iat=={(1,)*i+(0,)*(5-i):i+1 for i in range(6)},'iat')
rules=[]
for feature,edges in zip('packets maximum duration syn ack fin'.split(),[[18],[245,255],[17545,56117,2937711,3020577,3030318],[3],[0,2,8],[0,1]]):
    rows=list(entries('bin_'+feature))
    if feature=="syn" and not rows:
        ensure(tables["bin_syn_0-gateway"]["attached_to"]=="Classify.bin_syn" and "16w0 &&& 16w65532: put_syn(0);" in src,"SYN gateway")
        print("SYN gateway: source mask used for offline check")
        rows=[((0,),(65532,),(0,))]
    rules.append((rows,edges))
dt={}
for line in (root/'bmv2/planter_v1/entries.txt').read_text().splitlines():
    items=line.split()
    if not items:continue
    k=tuple(map(int,items[3:10]))
    ensure(k not in dt and items[-1] in ('0','1'),line)
    dt[k]=int(items[-1])
ensure(set(dt)==set(itertools.product(*map(range,[2,3,6,7,2,4,3]))),'grid')
count=0
with gzip.open(root/'slot_test_v1/predictions.csv.gz','rt') as f:
    for r in csv.DictReader(f):
        n,mx,ns,sy,ak,fn=[int(r[k]) for k in ['packet_count','max_frame_bytes','duration_ns','syn_count','ack_count','fin_count']]
        us=ns//1000
        ensure(0<=us<=35000000 and ns%1000==0 and 1<=n<=65535,'domain')
        bins=[]
        for x,(rows,edges) in zip([n,mx,us,sy,ak,fn],rules):
            hits=[v[0] for k,m,v in rows if x&m[0]==k[0]]
            ensure(len(hits)<=1,'overlap')
            y=hits[0] if hits else len(edges)
            ensure(y==bisect.bisect_left(edges,x),(x,edges,hits,rows[:3]))
            bins.append(y)
        bins.insert(3,0 if us==0 or n==1 else iat[tuple(int(us>c) for c in cuts.get(n,(35000000,)*5))])
        ensure(dt[tuple(bins)]==int(r['unlimited']),'vote mismatch')
        count+=1
ensure(count==27733,'test size')
print('V2 context: keys, 3456 thresholds, 6 IAT codes; Python with Planter votes matched',count)
# Keep the same header length. Use two explicit 32-bit fields for elapsed time.
src=src.replace('bit<64> ns;', 'bit<32> reserved_hi; bit<32> elapsed_us;').replace('h.ev.ns[31:0]','h.ev.elapsed_us')
src=src[:src.index('struct meta_t')]+'struct meta_t { bit<1> initialized; }\n'+src[src.index('parser Parse'):]
src=src.replace('state start { native_parser','state start { m.initialized=1; native_parser')
prefix=src[:src.index('    action put_packets')]
defs=src[len(prefix):src.index('    apply {')]
guard=src[src.index('    apply {'):src.index('            bin_packets.apply();')]
classify=src[src.index('            bin_packets.apply();'):src.index('        } else { dp.drop_ctl')]
tail=src[src.index('        } else { dp.drop_ctl'):]
fixed='        const entries = {\n'+''.join('            ('+', '.join(map(str,k))+'): vote('+str(v)+');\n' for k,v in sorted(dt.items()))+'        }\n'
ensure(defs.count('size = 8192;')==1,'table')
defs=defs.replace('        size = 8192;',fixed+'        size = 8192;')
def save(name,s):
    ensure(s.count('{')==s.count('}') and s.count(': vote(') in (0,6048),name)
    (out/(name+'.p4')).write_text(s)
    print(name,hashlib.sha256(s.encode()).hexdigest()[:16])
save('fixed_us',prefix+defs+guard+classify+tail)
# Inputs: op=0, partial=1 for first packet. op=1 reads a valid externally selected slot.
guard=guard.replace('h.ev.op == 1','h.ev.flow_slot < 768 && h.ev.op <= 1')
regs='    bit<32> begin_us; bit<32> last_us;\n'
read=''
update=''
for name,w,init,step,target in [
 ('begin',32,'h.stamp.now[31:0]','','begin_us'),
 ('last',32,'h.stamp.now[31:0]','v=h.stamp.now[31:0];','last_us'),
 ('pk',16,'16w1','v=v+1;','h.ev.pk'),
 ('mx',16,'h.stamp.wire','if (h.stamp.wire>v) { v=h.stamp.wire; }','h.ev.mx'),
 *[(name,16,f'(bit<16>)h.tcp.flags[{b}:{b}]',f'if (h.tcp.flags[{b}:{b}]==1) {{ v=v+1; }}','h.ev.'+name) for name,b in [('sy',1),('ak',4),('fn',0)]]]:
    t=f'bit<{w}>'
    regs+=f'    Register<{t}, bit<16>>(768,{w}w0) reg_{name};\n'
    for act,code in [('get','old=v;'),('init',f'old=v; v={init};'),('push','old=v; '+step)]:
        if act=='push' and not step:continue
        regs+=f'''    RegisterAction<{t},bit<16>,{t}>(reg_{name}) {act}_{name} = {{
        void apply(inout {t} v,out {t} old) {{ {code} }}
    }};
'''
    read+=f'                {target}=get_{name}.execute(h.ev.flow_slot);\n'
    update+=f'                if (h.ev.partial == 1) {{ init_{name}.execute(h.ev.flow_slot); }}'
    if step:update+=f' else {{ push_{name}.execute(h.ev.flow_slot); }}'
    update+='\n'
for name,joined in [('stats',False),('stats_fixed',True)]:
    body=guard+'''            h.ev.alarm=0;
            if (h.ev.op == 0) {
'''+update+'            } else {\n'+read+'                h.ev.elapsed_us=last_us-begin_us;\n'+(classify if joined else '')+'            }\n'
    save(name,prefix+regs+(defs if joined else '')+body+tail)
