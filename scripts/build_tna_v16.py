from pathlib import Path
import json,sys
if len(sys.argv)>1:
 for name,names in [('full',['source_addr','source_epoch','source_count']),('packed',['source_addr','source_pair'])]:
  p,=(Path(sys.argv[1])/name).rglob('context.json')
  t=json.loads(p.read_text())['tables']
  assert {x['name']:x['size'] for x in t if x['table_type']=='stateful'}=={'Classify.'+k:256 for k in names}
  print('PASS',name,names)
 sys.exit()
s=Path('p4/tofino/v154/bitmap.p4').read_text()
g=Path('p4/tofino/v151/on_zero.p4').read_text()
head=s[:s.index('    bit<16> di;')].replace('1: ok; 2: ok;','2: ok;').replace('3: check;','3: ok;').replace('4: check;','')
head=head[:head.index('    state check {')]+head[head.index('    state ok {'):]
regs=g[g.index('    Hash<bit<32>'):g.index('    bit<32> begin_us;')]
body=g[g.index('                bucket=gate_hash'):g.index('                wr_a=0;',g.index('                bucket=gate_hash'))]
tail=g[g.index('                    delta=h.ev.epoch'):g.index('                    head_idx=get_cursor')]
for name in ('full','packed'):
 r,b,t=regs,body,tail
 if name=='packed':
  r=r[:r.index('    Register<bit<32>,bit<32>>(256,32w0) source_epoch')]+'''
    bit<32> pair_old;
    Register<bit<32>,bit<32>>(256,32w0) source_pair;
    RegisterAction<bit<32>,bit<32>,bit<32>>(source_pair) exchange_pair = {
        void apply(inout bit<32> v,out bit<32> old) {
            old=v;
            if (h.ev.op==3) { v=h.ev.reserved_hi; }
        }
    };
'''+r[r.index('    action reset_decay'):]
  b=b[:b.index('                previous_epoch=')]+'''
                pair_old=exchange_pair.execute(bucket);
                previous_count=pair_old[15:0];
                previous_epoch=(bit<32>)pair_old[31:16];
'''
 out=head+r+'''
    apply {
        tm.bypass_egress=1; tm.ucast_egress_port=2;
        if (fp.parser_err==0 && h.ev.isValid() && ig.ingress_port==1 && m.initialized==1) {
'''+b+'''
                if (h.ev.op==2) {
'''+t+'''
                    if (h.ev.count>=2) { h.ev.result=1; } else { h.ev.result=0; }
                }
        } else { dp.drop_ctl=1; }
    }
}
'''+s[s.index('control Emit'):]
 assert out.count('{')==out.count('}') and 'exchange_addr.execute' in out
 Path('p4/tofino/v16/'+name+'.p4').write_text(out)
