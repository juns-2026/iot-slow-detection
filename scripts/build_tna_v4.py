from pathlib import Path
import json,itertools,re,hashlib
v=Path("p4/tofino/v3")
out=v.parent/'v4'
ctx=Path('results/experiment3/tofino/tna_v3_8awbO6/fixed_us/pipe/context.json')
ts={t['name']:t for t in json.loads(ctx.read_text())['tables']}
def require(test,msg):
    if not test:raise ValueError(msg)
def mapping(t):
    pairs={}
    for e in t['static_entries']:
        key=tuple(int(f['value'],16) for f in e['match_key_fields_values'])
        require(key not in pairs,key)
        pairs[key]=tuple(int(f['value'],16) for f in e['action_parameters_values'])
    return pairs
votes=mapping(ts['Classify.dt'])
require(set(votes)==set(itertools.product(*map(range,[2,3,6,7,2,4,3]))),'grid')
require([(k['start_bit'],k['bit_width']) for k in ts['Classify.iat_code']['match_key_fields']]==[(31,1)]*5,'iat key')
cuts=mapping(ts['Classify.thresholds'])
require(len(cuts)==3456,'thresholds')
def sub(s,a,b):
    require(s.count(a)==1,a)
    return s.replace(a,b)
def common(name,sha):
    s=(v/(name+'.p4')).read_text()
    require(hashlib.sha256(s.encode()).hexdigest().startswith(sha),name+' version mismatch')
    s=sub(s,'m.initialized=1;', 'm.initialized=0;')
    s=sub(s,'transition select(h.ev.op) { 0: read_data; default: accept; }','''transition select(h.ev.flow_slot) {
            16w0 &&& 16w65024: valid_slot;
            16w512 &&& 16w65280: valid_slot;
            default: accept;
        }
    }
    state valid_slot {
        transition select(h.ev.op) {
            0: read_data;
            1: valid_event;
            default: accept;
        }
    }
    state valid_event {
        m.initialized=1;
        transition accept;''')
    s=sub(s,'pkt.extract(h.tcp);\n        transition accept;', 'pkt.extract(h.tcp);\n        transition valid_event;')
    return sub(s,'h.ev.flow_slot < 768 && h.ev.op <= 1','m.initialized == 1')
for i in range(65536):
    require(((i&65024)==0 or (i&65280)==512)==(i<768),i)
for i in range(256):require((i in (0,1))==(i<=1),i)
print('Slot predicate 65536 and opcode predicate 256 checked')
stats=common('stats','ecca4ddc940c5996')
joint=common('stats_fixed','517669941ee75977')
def check_tables(s):
    for table,action,ref in [('dt','vote',votes),('thresholds','cuts',cuts)]:
        part=s.split('    table '+table+' {')[1].split('        }\n        size')[0]
        rows=re.findall(r'([0-9, ()]+): '+action+r'\(([0-9, ]+)\);',part)
        values={tuple(map(int,k.strip().strip('()').split(','))):tuple(map(int,val.split(','))) for k,val in rows}
        require(len(rows)==len(ref) and ref==values,table)
check_tables(joint)
print('V3 compiler context matches 6048 votes and 3456 threshold vectors')
def emit(name,s):
    require(s.count('{')==s.count('}'),name)
    if name!='stats_guard':check_tables(s)
    (out/(name+'.p4')).write_text(s)
    print(name,hashlib.sha256(s.encode()).hexdigest()[:16])
emit('stats_guard',stats)
# Explicit match-action dependency: timestamp difference first, then IAT.
def phase(name,body):
    return f'''
    action calc_{name}() {{
        {body}
    }}
    table step_{name} {{
        key = {{ h.ev.op : exact; }}
        actions = {{ calc_{name}; NoAction; }}
        size = 2;
        const default_action = NoAction();
        const entries = {{ 1: calc_{name}(); }}
    }}
'''
elapsed='h.ev.elapsed_us=last_us-begin_us;'
diff='\n            '.join(f'd{i}=c{i}-h.ev.elapsed_us;' for i in range(5))
joint=sub(joint,elapsed,'step_elapsed.apply();')
def stages(s,extra):
    return sub(s,'    apply {\n        tm.bypass_egress',phase('elapsed',elapsed)+extra+'    apply {\n        tm.bypass_egress')
emit('joint_steps',stages(sub(joint,diff,'step_diff.apply();'),phase('diff',diff)))
# Alternative: action-data thresholds minus PHV operand directly at lookup.
fused=sub(joint,diff,'')
for i in range(5):
    fused=sub(fused,f'c{i}=a{i};',f'd{i}=a{i}-h.ev.elapsed_us;')
emit('joint_lookup',stages(fused,''))
