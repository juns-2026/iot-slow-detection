from pathlib import Path
import csv,json,gzip,socket,zlib
from collections import defaultdict
root=Path('results/experiment3')
run=root/'tofino/tna_v5_2fcAVN'
def check(ok,msg):
    if not ok:raise ValueError(msg)
for module in ['runtime_steps','fixed_steps']:
    ctx=json.loads((run/module/'pipe/context.json').read_text())
    tables={t['name']:t for t in ctx['tables']}
    for reg in 'begin last pk mx sy ak fn'.split():
        check(tables['Classify.reg_'+reg]['size']==768,reg)
    check([(k['start_bit'],k['bit_width']) for k in tables['Classify.iat_code']['match_key_fields']]==[(31,1)]*5,'iat')
    for name,size,num in [('dt',8192,6048),('thresholds',4096,3456)]:
        t=tables['Classify.'+name]
        check(t['size']==size,name)
        rows=[tuple(int(a['value'],16) for a in e['match_key_fields_values']+e['action_parameters_values']) for e in t.get('static_entries',[])]
        with (run/(name+'.csv')).open() as f:
            r=csv.reader(f);next(r)
            ref=[tuple(map(int,row)) for row in r]
        check(len(ref)==num and sorted(rows)==(sorted(ref) if module=='fixed_steps' else []),name)
    print(module,'context OK', (run/module/'elapsed.txt').read_text().strip(),'s')
groups=defaultdict(list)
with gzip.open(root/'slot_test_v1/slot_test_events.csv.gz','rt') as f:
    for r in csv.DictReader(f):
        groups[(r['source_pcap'],int(r['segment']))].append((r['src_ip'],int(r['timestamp_ns'])//10000000000))
def idx(ip):return zlib.crc32(socket.inet_aton(ip))&255
def transition(tag,prev,c,src,epoch):
    delta=(epoch-prev)&0xffffffff
    x=(c>>delta) if tag==src and delta<16 else 0
    return min(x+1,65535)
expected={('BenignTraffic.pcap',1):(4887,2879),('DDoS-SlowLoris.pcap',1):(24071,23727),('DDoS-SlowLoris.pcap',2):(1648,1458)}
check(set(groups)==set(expected),'groups')
for key,events in groups.items():
    regs=[(None,0,0)]*256
    ref={}
    hits=0
    for src,epoch in events:
        i=idx(src)
        tag,t,c=ref.get(i,(src,epoch,0))
        check(epoch>=t,'order')
        n=min(65535,1+((c if tag==src else 0)//(2**min(16,epoch-t))))
        ref[i]=(src,epoch,n)
        result=transition(*regs[i],src,epoch)
        check(n==result,'mismatch')
        regs[i]=(src,epoch,result)
        hits+=result>=2
    check((len(events),hits)==expected[key],key)
    print(key,len(events),'gate hits',hits)
a='192.0.2.1'
b=next(ip for ip in ('198.18.0.'+str(i) for i in range(256)) if idx(ip)==idx(a))
check(transition(a,1,65535,b,1)==1 and transition(a,1,65535,a,1)==65535,'collision/saturation')
for d in range(18):
    for c in range(65536):
        check(transition(a,0,c,a,d)==min(65535,1+c//(2**d)),'shift')
print('Python gate edge checks OK')
src=Path('p4/tofino/v5/runtime_steps.p4').read_text()
src=src.replace('transition select(h.ev.flow_slot) {','''transition select(h.ev.op) {
            2: valid_event;
            3: valid_event;
            default: check_slot;
        }
    }
    state check_slot {
        transition select(h.ev.flow_slot) {''')
defs='''
    Hash<bit<32>>(HashAlgorithm_t.CRC32) gate_hash;
    bit<32> bucket; bit<32> delta; bit<32> previous_tag;
    bit<32> previous_epoch; bit<16> previous_count; bit<16> carry;
'''
calls=''
for field,w,target in [('addr',32,'previous_tag'),('epoch',32,'previous_epoch'),('count',16,'previous_count')]:
    t=f'bit<{w}>'
    defs+=f'''
    Register<{t},bit<32>>(256,{w}w0) source_{field};
    RegisterAction<{t},bit<32>,{t}>(source_{field}) exchange_{field} = {{
        void apply(inout {t} v,out {t} old) {{
            old=v;
            if (h.ev.op==3) {{ v=h.ev.{field}; }}
        }}
    }};
'''
    calls+=f'                {target}=exchange_{field}.execute(bucket);\n'
defs+='    action reset_decay() { carry=0; }\n'
for d in range(16):defs+=f'    action decay_{d}() {{ carry=previous_count >> {d}; }}\n'
defs+='    table decay {\n        key = { delta: exact; }\n        actions = { reset_decay; '+''.join(f'decay_{d}; ' for d in range(16))+'}\n        size=16;\n        const default_action=reset_decay();\n        const entries = {\n'+''.join(f'            {d}: decay_{d}();\n' for d in range(16))+'        }\n    }\n'
gate='''            if (h.ev.op==2 || h.ev.op==3) {
                bucket=gate_hash.get({h.ev.addr});
                bucket=bucket & 32w255;
                h.ev.slot=bucket[7:0];
'''+calls+'''                if (h.ev.op==2) {
                    delta=h.ev.epoch-previous_epoch;
                    decay.apply();
                    if (previous_tag!=h.ev.addr) { carry=0; }
                    h.ev.count=carry |+| 16w1;
                    h.ev.result=0;
                    if (carry==0) { h.ev.result=1; }
                }
            }'''
pre=src[:src.index('    bit<32> begin_us;')]
apply=src[src.index('    apply {\n        tm.bypass'):src.index('            if (h.ev.op == 0) {')]
tail=src[src.index('        } else { dp.drop_ctl'):]
alone=pre+defs+apply+gate+' else { dp.drop_ctl=1; }\n'+tail
combined=pre+defs+src[len(pre):].replace('            if (h.ev.op == 0) {',gate+' else if (h.ev.op == 0) {')
for name,p in [('gate',alone),('gate_stats',combined)]:
    check(p.count('{')==p.count('}'),name)
    Path('p4/tofino/v6/'+name+'.p4').write_text(p)
