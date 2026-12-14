from pathlib import Path
import json,sys
def audit(p):
 t={x['name']:x for x in json.loads(p.read_text())['tables']}
 def pairs(n):
  for e in t['Classify.'+n]['static_entries']:
   yield tuple(int(k['value'],16) for k in e['match_key_fields_values']),int(e['action_parameters_values'][0]['value'],16)
 masks=dict(pairs('masks'))
 bases=dict(pairs('group_base'))
 assert t['Classify.bitmap']['size']==32 and t['Classify.cursor']['size']==1
 k=t['Classify.masks']['match_key_fields'][1]
 assert (k['start_bit'],k['bit_width'])==(0,5)
 assert len(masks)==64 and len(bases)==32
 assert dict(pairs('priority_bit'))=={(1<<i,):i for i in range(32)}
 for e in t['Classify.priority_bit']['static_entries']:
  k=e['match_key_fields_values'][0]
  assert int(k['mask'],16)==2*int(k['value'],16)-1
 for i in range(1024):
  b=i%32
  assert bases[i//32,]+b==i
  assert masks[3,b]==0xffffffff^(1<<b) and masks[4,b]==1<<b
 print('PASS context: 1024 slots, 64 masks, 32 priority entries, 32 bases',p)
if len(sys.argv)>1:
 p,=Path(sys.argv[1]).rglob('context.json')
 audit(p)
 sys.exit()
s=Path('p4/tofino/v152/bitmap.p4').read_text()
for a,b in [
 ('struct meta_t { bit<1> initialized;', 'struct meta_t { bit<32> slot_mask; bit<1> initialized;'),
 ('state start { m.initialized=0;', 'state start { m.slot_mask=0; m.initialized=0;'),
 ('bit<32> mask=0;', ''),
 ('mask=x;', 'm.slot_mask=x;'),
 ('v & mask;', 'v & m.slot_mask;'),
 ('v | mask;', 'v | m.slot_mask;'),
 ('''masks.apply();
                if (h.ev.op==3) { word=take.execute(idx); }
                else { word=release_bit.execute(idx); }''','''word=0;
                if (masks.apply().hit) {
                    if (h.ev.op==3) { word=take.execute(idx); }
                    else { word=release_bit.execute(idx); }
                } else { dp.drop_ctl=1; }''')]:
 if s.count(a)!=1:raise ValueError(a)
 s=s.replace(a,b)
Path('p4/tofino/v153/bitmap.p4').write_text(s)
