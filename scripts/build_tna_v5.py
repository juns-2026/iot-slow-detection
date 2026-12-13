from pathlib import Path
import hashlib,re,csv,json,sys
v=Path('p4/tofino/v4')
o=v.parent/'v5'
dest=Path(sys.argv[1])
ctx=Path('results/experiment3/tofino/tna_v3_8awbO6/fixed_us/pipe/context.json')
ts={t['name']:t for t in json.loads(ctx.read_text())['tables']}
def check(c,m):
    if not c:raise ValueError(m)
def sub(s,a,b):
    check(s.count(a)==1,a)
    return s.replace(a,b)
def export(s,name,action,n,header):
    p=s.index('    table '+name+' {')
    i=s.index('        const entries = {',p)
    j=s.index('\n        }',i)+len('\n        }')
    check('    table ' not in s[p+10:i],name)
    rows=re.findall(r'([0-9, ()]+): '+action+r'\(([0-9, ]+)\);',s[i:j])
    data={tuple(map(int,k.strip().strip('()').split(','))):tuple(map(int,val.split(','))) for k,val in rows}
    ref={}
    for e in ts['Classify.'+name]['static_entries']:
        ref[tuple(int(a['value'],16) for a in e['match_key_fields_values'])]=tuple(int(a['value'],16) for a in e['action_parameters_values'])
    check(data==ref and len(data)==len(rows)==n,name)
    with (dest/(name+'.csv')).open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(header.split())
        for k,val in sorted(data.items()):w.writerow(k+val)
    return s[:i]+s[j:]
for variant,sha in [('steps','dff2b0916e6e59bf'),('lookup','d290ede61b4b39c9')]:
    s=(v/('joint_'+variant+'.p4')).read_text()
    check(hashlib.sha256(s.encode()).hexdigest().startswith(sha),'V4 changed')
    # These two phase tables are only invoked on the decision path. A keyless
    # constant default avoids a possible NoAction leaving result bits unset.
    for step in (['elapsed','diff'] if variant=='steps' else ['elapsed']):
        a=s.index('    table step_'+step+' {')
        b=s.index('\n    }',a)+6
        s=s[:a]+f'''    table step_{step} {{
        actions = {{ calc_{step}; }}
        const default_action = calc_{step}();
    }}'''+s[b:]
    if variant=='lookup':
        s=sub(s,'    bit<32> c0; bit<32> c1; bit<32> c2; bit<32> c3; bit<32> c4;','')
    (o/('fixed_'+variant+'.p4')).write_text(s)
    s=export(s,'thresholds','cuts',3456,'pk a0 a1 a2 a3 a4')
    s=export(s,'dt','vote',6048,'packets maximum duration iat syn ack fin label')
    check('size = 8192;' in s and 'size = 4096;' in s and s.count('{')==s.count('}'),'tables')
    (o/('runtime_'+variant+'.p4')).write_text(s)
    print(variant,'V3 context matched 3456 threshold vectors + 6048 votes')
