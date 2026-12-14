from pathlib import Path
import json,sys
modes=['nogate','full','packed']
if len(sys.argv)>1:
 for name in modes:
  p,=(Path(sys.argv[1])/name).rglob('context.json')
  ts=json.loads(p.read_text())['tables']
  regs={x['name'].split('.')[-1]:x['size'] for x in ts if x['table_type']=='stateful'}
  expected=dict(bitmap=32,cursor=1,way_a=4096,way_b=4096)
  expected.update({'reg_'+k:1024 for k in 'begin last pk mx sy ak fn'.split()})
  for k in {'nogate':[],'full':['addr','count','epoch'],'packed':['addr','pair']}[name]:expected['source_'+k]=256
  if regs!=expected:raise ValueError((name,regs))
  for k,n in [('dt',6048),('thresholds',3456)]:
   x,=[x for x in ts if x['name']=='Classify.'+k]
   if x['size']<n:raise ValueError(k)
  print(name,'PASS register depths and runtime table capacities',regs)
 sys.exit()
root=Path('p4/tofino')
b=(root/'v154/bitmap.p4').read_text()
s=(root/'v151/on_zero.p4').read_text()
def cut(x,l,r):
 i=x.index(l);return x[i:x.index(r,i)]
stats=cut(s,'    bit<32> begin_us;', '    bit<1> eligible;').replace('(1536,','(1024,')
assert stats.count('(1024,')==7
data=cut(s,'if (h.ev.op == 0) {','        } else { dp.drop_ctl = 1; }')
for name in modes:
 gd=ga=ops=''
 if name!='nogate':
  g=(root/'v161'/f'{name}.p4').read_text().replace('h.ev.op==3','h.ev.op==6').replace('h.ev.op==2','h.ev.op==5')
  gd=cut(g,'    Hash<bit<32>', '    apply {\n')
  ga='if (h.ev.op==5 || h.ev.op==6) {\n'+cut(g,'                bucket=gate_hash','        } else { dp.drop_ctl=1; }')+'            } else '
  ops='5: ok; 6: ok;'
 x=b.replace('1: ok; 2: ok;',ops+' 1: ok; 2: ok; 0: check; 7: check;')
 x=x.replace('0: ok; default: accept;', '0: checked; default: accept;').replace('    state ok {','''    state checked { transition select(h.ev.op) { 0: data_in; default: ok; } }
    state data_in { pkt.extract(h.stamp); pkt.extract(h.ip); pkt.extract(h.tcp); transition ok; }
    state ok {''')
 assert '0: checked;' in x
 x=x.replace('    apply {\n',stats+gd+'    apply {\n')
 x=x.replace('            di=(bit<16>)','            '+ga+'if (h.ev.op==0 || h.ev.op==7) {\n                '+data+'            } else {\n            di=(bit<16>)')
 x=x.replace('h.ev.reserved_hi=word;', 'h.ev.reserved_hi=word;\n            }')
 assert x.count('{')==x.count('}') and x.count('dt.apply();')==1
 (root/'v17'/f'{name}.p4').write_text(x)
 print(name,len(x))
