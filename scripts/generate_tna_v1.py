"""Generate independently compilable TNA experiments from the tested BMv2 source."""
from pathlib import Path
import hashlib, itertools, re, json
base=Path('p4/bmv2/packet_v1.p4')
plan=Path('results/experiment3/bmv2/planter_v1')
dest=Path('p4/tofino/v1')
for path,digest in json.loads((dest/'inputs.json').read_text()).items():
    if hashlib.sha256(Path(path).read_bytes().replace(b'\r\n',b'\n')).hexdigest()!=digest:
        raise SystemExit('输入版本已变化，请核对 '+path)
s=base.read_text()
entries={}
for line in (plan/'entries.txt').read_text().splitlines():
    a=line.split()
    if not a: continue
    k=tuple(map(int,a[3:10]))
    if len(a)!=12 or a[:3]!=['table_add','Classify.dt','Classify.vote'] or a[10]!='=>' or a[-1] not in ('0','1') or k in entries:
        raise ValueError(line)
    entries[k]=a[-1]
dims=[len(v)+1 for v in json.loads((plan/'encoding.json').read_text()).values()]
if dims!=[2,3,6,7,2,4,3] or set(entries)!=set(itertools.product(*map(range,dims))):
    raise ValueError('Planter grid mismatch')
print('Planter grid verified',len(entries))
pre='''#include <core.p4>
#include <tna.p4>
struct empty_header_t {}
struct empty_metadata_t {}
#include "util.p4"
''' + s[s.index('// Private'):s.index('parser Parse')] + '''
parser Parse(packet_in pkt, out headers_t h, out meta_t m, out ingress_intrinsic_metadata_t ig) {
    TofinoIngressParser() native_parser;
    state start { native_parser.apply(pkt,ig); transition ethernet; }
    state ethernet {
''' + s[s.index('        pkt.extract(h.eth)'):s.index('control Verify')] + '''
control Classify(inout headers_t h, inout meta_t m, in ingress_intrinsic_metadata_t ig,
    in ingress_intrinsic_metadata_from_parser_t fp,
    inout ingress_intrinsic_metadata_for_deparser_t dp,
    inout ingress_intrinsic_metadata_for_tm_t tm) {
'''
end='''
    }
}
control Emit(packet_out pkt, inout headers_t h, in meta_t m,
             in ingress_intrinsic_metadata_for_deparser_t dp) {
    apply { pkt.emit(h.eth); pkt.emit(h.ev); }
}
Pipeline(Parse(),Classify(),Emit(),EmptyEgressParser(),EmptyEgress(),EmptyEgressDeparser()) pipe;
Switch(pipe) main;
'''
guard='''    apply {
        tm.bypass_egress = 1w1;
        tm.ucast_egress_port = 2;
        if (fp.parser_err == 0 && h.ev.isValid() && ig.ingress_port == 1 && h.ev.fid < 32768 && h.ev.partial <= 1) {
            h.ev.prediction = 255;
            h.ev.alarm = 0;
'''
def write(name,decl,body):
    code=pre+decl+guard+body+'\n        } else { dp.drop_ctl = 1; }'+end
    if code.count('{')!=code.count('}') or '.read(' in code or '.write(' in code: raise ValueError(name)
    (dest/(name+'.p4')).write_text(code)
table=s[s.index('    action vote'):s.index('    apply {',s.index('    action vote'))]
encode=s[s.index('                    m.gaps ='):s.index('                    dt.apply();')]
vote='            dt.apply();\n            h.ev.alarm = h.ev.prediction;'
write('shell','', '            h.ev.result = 5;')
write('planter',table,vote)
rows='        const entries = {\n'+''.join('            ('+', '.join(map(str,k))+'): vote('+v+');\n' for k,v in sorted(entries.items()))+'        }\n'
write('fixed',table.replace('        size = 8192;',rows+'        size = 8192;'),vote)
write('encoded',table,encode+vote)
hashcode='''    Hash<bit<32>>(HashAlgorithm_t.CRC32) src_hash;
'''
index='''            m.idx = src_hash.get({h.ev.addr});
            m.idx = m.idx & 32w255;'''
write('counter',hashcode+'''
    Register<bit<32>,bit<32>>(256,32w0) hits;
    RegisterAction<bit<32>,bit<32>,bit<32>>(hits) bump = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; v=v+1; }
    };
''','''            if (h.ev.op == 0) { h.ev.addr = h.ip.src; }
'''+index+'''
            h.ev.until_tick = bump.execute(m.idx);''')
# Direct lowering deliberately keeps wide cells and separate accesses for feasibility diagnostics.
regs=re.findall(r'register<bit<(\d+)>>\((\d+)\) (\w+);',s)
body=s[s.index('            directory.read'):s.index('            sm.egress_spec')]
body=re.sub(r'hash\(m.idx,.*?;',index.strip(),body)
decl=hashcode
if len(regs)!=7: raise ValueError(regs)
for w,n,name in regs:
    t=f'bit<{w}>'
    decl+=f'''    Register<{t},bit<32>>({n},{w}w0) {name};
    RegisterAction<{t},bit<32>,{t}>({name}) fetch_{name} = {{
        void apply(inout {t} v, out {t} old) {{ old=v; }}
    }};
'''
    body=re.sub(name+r'\.read\(([^,]+),\s*(.+?)\);',lambda a:f'{a[1]} = fetch_{name}.execute({a[2]});',body)
    match=re.findall(name+r'\.write\(([^,]+),\s*(.+?)\);',body)
    if len(match)!=1: raise ValueError(name)
    idx,val=match[0]
    decl+=f'''    {t} next_{name};
    RegisterAction<{t},bit<32>,bit<1>>({name}) store_{name} = {{
        void apply(inout {t} v, out bit<1> done) {{ v=next_{name}; done=1; }}
    }};
'''
    body=re.sub(name+r'\.write\(.+?\);',f'next_{name} = {val}; store_{name}.execute({idx});',body)
write('direct',decl+table,body)
