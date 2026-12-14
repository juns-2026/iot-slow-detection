from pathlib import Path
import sys,json
if len(sys.argv)>1:
 p,=Path(sys.argv[1]).rglob('context.json')
 t={x['name']:x for x in json.loads(p.read_text())['tables']}
 for name in ('way_a','way_b'):
  assert t['Classify.'+name]['size']==4096
 print('PASS two 4096-entry ways')
 sys.exit()
s=Path('p4/tofino/v153/bitmap.p4').read_text()
s=s.replace('2: ok;', '1: ok; 2: ok;')
a=s.index('    bit<8> idx;')
extra='    bit<16> di; bit<32> a_old; bit<32> b_old; bit<1> success;\n'
for w in 'ab':
 extra+='''
    Register<bit<32>,bit<16>>(4096,32w0) way_W;
    RegisterAction<bit<32>,bit<16>,bit<32>>(way_W) read_W = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<1>>(way_W) change_W = {
        void apply(inout bit<32> v,out bit<1> ok) {
            if (v==h.ev.addr) { v=h.ev.epoch; ok=1; } else { ok=0; }
        }
    };
'''.replace('_W','_'+w)
s=s[:a]+extra+s[a:]
s=s.replace('if (h.ev.op==2) {','''di=(bit<16>)h.ev.fid[11:0];
            word=0;
            if (h.ev.op==1) {
                a_old=read_a.execute(di);
                b_old=read_b.execute(di);
                h.ev.addr=a_old; h.ev.epoch=b_old;
            } else if (h.ev.op==2) {''')
a=s.index('                word=0;',s.index('idx=(bit<8>)'))
b=s.index('                } else { dp.drop_ctl',a)
s=s[:a]+'''                if (masks.apply().hit) {
                    if (h.ev.slot==0) { success=change_a.execute(di); }
                    else { success=change_b.execute(di); }
                    if (success==1) {
                        h.ev.result=0;
                        if (h.ev.op==3) { word=take.execute(idx); }
                        else { word=release_bit.execute(idx); }
                    } else { h.ev.result=3; }
'''+s[b:]
assert s.count('change_a.execute')==1 and s.count('{')==s.count('}')
Path('p4/tofino/v154/bitmap.p4').write_text(s)
