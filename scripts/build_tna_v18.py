from pathlib import Path
import sys,json,csv
configs={'n4':(0,4096),'n8':(0,8192),'n16':(0,16384),'p4':(1,4096)}
if len(sys.argv)>1:
 run=Path(sys.argv[1])
 for name,(gate,d) in configs.items():
  p,=(run/name).rglob('context.json')
  ts=json.loads(p.read_text())['tables']
  regs={x['name'].split('.')[-1]:x['size'] for x in ts if x['table_type']=='stateful'}
  expected=dict(bitmap=64,cursor=1,way_a=d,way_b=d)
  expected.update({'reg_'+k:2048 for k in 'begin last pk mx sy ak fn'.split()})
  if gate:expected.update(source_addr=256,source_pair=256)
  assert regs==expected,regs
  tables={x['name']:x for x in ts}
  assert tables['Classify.dt']['size']>=6048 and tables['Classify.thresholds']['size']>=3456
  bases=tables['Classify.group_base']['static_entries']
  assert {int(e['match_key_fields_values'][0]['value'],16):int(e['action_parameters_values'][0]['value'],16) for e in bases}=={i:i*32 for i in range(64)}
  print(name,'context OK')
 for x in csv.DictReader(open(run/'summary.csv')):
  r=[int(x[k+'_units']) for k in ('SRAM','TCAM','MapRAM')]
  print(x['module'],r,'within cap',all(a<=b for a,b in zip(r,(54,8,26))))
 sys.exit()
for name,(gate,d) in configs.items():
 src=Path('p4/tofino/v17')/('packed.p4' if gate else 'nogate.p4')
 s=src.read_text()
 for a,b,n in [('flow_slot[15:10]','flow_slot[15:11]',1),('flow_slot[9:5]','flow_slot[10:5]',1),('v==31','v==63',1),('>>(32,32w0xffffffff)','>>(64,32w0xffffffff)',1),('>>(1024,','>>(2048,',7),('>>(4096,32w0) way_',f'>>({d},32w0) way_',2),('fid[11:0]',f'fid[{d.bit_length()-2}:0]',1)]:
  assert s.count(a)==n,a
  s=s.replace(a,b)
 s=s.replace('size = 32;','size = 64;',1).replace('31: set_base(992);','\n            '.join(f'{i}: set_base({32*i});' for i in range(31,64)))
 assert s.count(': set_base(')==64
 Path(f'p4/tofino/v18/{name}.p4').write_text(s)
