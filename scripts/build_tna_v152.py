from pathlib import Path
import re
src=Path('p4/tofino/v151/bitmap.p4').read_text()
old='action choose(bit<5> b) { h.ev.flow_slot=6w0 ++ idx[4:0] ++ b; h.ev.result=0; }'
assert src.count(old)==src.count('priority_bit.apply();')==1
for i in range(32):
 assert f'32w{1<<i} &&& 32w{(2<<i)-1}: choose({i});' in src
 for op,x in [(3,0xffffffff^(1<<i)),(4,1<<i)]:
  assert f'({op},{i}): make_mask(32w{x});' in src
base="""bit<16> base;
    action set_base(bit<16> x) { base=x; }
    table group_base {
        key = { idx: exact; }
        actions = { set_base; }
        size = 32;
        const default_action = set_base(0);
        const entries = {
""" + ''.join(f'            {i}: set_base({32*i});\n' for i in range(32)) + """        }
    }
    action choose(bit<16> b) { h.ev.flow_slot=base+b; h.ev.result=0; }"""
s=src.replace(old,base).replace('priority_bit.apply();','group_base.apply(); priority_bit.apply();')
s=s.replace('bit<32> mask;', 'bit<32> mask=0;')
bases=dict((int(i),int(x)) for i,x in re.findall(r'(\d+): set_base\((\d+)\);',s))
assert all(bases[i]+b==(i<<5|b) for i in range(32) for b in range(32))
Path('p4/tofino/v152/bitmap.p4').write_text(s)
print('1024 slot encodings and 64 mask constants checked')
