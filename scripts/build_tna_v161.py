from pathlib import Path
import json,sys
if len(sys.argv)>1:
 for name,names in [('full',['source_addr','source_epoch','source_count']),('packed',['source_addr','source_pair'])]:
  p,=(Path(sys.argv[1])/name).rglob('context.json')
  t=json.loads(p.read_text())['tables']
  assert {x['name']:x['size'] for x in t if x['table_type']=='stateful'}=={'Classify.'+k:256 for k in names}
  print('PASS',name,names)
 sys.exit()
table="""    action mark_gate(bit<8> verdict) { h.ev.result=verdict; }
    table gate_bit {
        key = { carry: exact; }
        actions = { mark_gate; }
        const default_action = mark_gate(1);
        size = 2;
        const entries = { 0: mark_gate(0); }
    }
"""
old='if (h.ev.count>=2) { h.ev.result=1; } else { h.ev.result=0; }'
for name in ('full','packed'):
 s=Path('p4/tofino/v16',name+'.p4').read_text()
 if s.count(old)!=1 or s.count('    apply {\n')!=1 or s.count('h.ev.count=carry |+| 16w1;')!=1:
  raise ValueError(name+' unexpected V16 source')
 out=s.replace('    apply {\n',table+'    apply {\n').replace(old,'gate_bit.apply();')
 if out.replace(table,'').replace('gate_bit.apply();',old)!=s:raise ValueError(name)
 Path('p4/tofino/v161',name+'.p4').write_text(out)
for carry in range(65536):
 if (min(65535,carry+1)>=2)!=(carry!=0):raise ValueError(carry)
print('PASS 65536 carry values including saturation')
