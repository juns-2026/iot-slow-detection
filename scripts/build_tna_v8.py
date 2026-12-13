from pathlib import Path
from hashlib import sha256
from itertools import product
import struct,zlib,collections
def check(x,m):
    if not x:raise ValueError(m)
def replace(s,x,y):
    check(s.count(x)==1,x)
    return s.replace(x,y)
# Bits: live directory entry, eligible source, busy FIFO head.
lut={(1,0,0):3,(1,0,1):3,(1,1,0):3,(1,1,1):3,
     (0,0,0):1,(0,0,1):1,(0,1,1):2,(0,1,0):0}
def sign(t,e):return ((t-e)&0xffffffff)>>31
def nxt(i):return 0 if i==767 else i+1
for i in range(768):check(nxt(i)==(i+1)%768,i)
times=[0,1,6,7,333501775,2**31-2,2**31-1]
for t,d,b,c in product(times,times,times,[0,1,65535]):
    check(lut[sign(t,d),int(c!=0),sign(t,b)]==(3 if d>t else 1 if c==0 else 2 if b>t else 0),'priority')
print('Priority and time boundaries OK; all 768 cursor positions OK')
fmt=struct.Struct('!I4sIHIBBHBHI')
for case,n in enumerate([774,4887,24071,1648]):
    raw=Path(f'results/experiment3/bmv2/slot_fifo_v1/case{case}.bin').read_bytes()
    check(len(raw)==n*fmt.size,case)
    tags={};directory={};deadline=[0]*768;head=0
    counts=collections.Counter()
    for seq,ip,epoch,fid,tick,partial,*ref in fmt.iter_unpack(raw):
        check(tick+7<2**31 and fid<32768 and partial<=1,'domain')
        idx=zlib.crc32(ip)&255
        tag,prev,old=tags.get(idx,(None,0,0))
        check(epoch>=prev,'order')
        carry=old>>min(16,epoch-prev) if tag==ip else 0
        count=min(65535,carry+1)
        until,prior=directory.get(fid,(0,0))
        status=lut[sign(tick,until),int(carry!=0),sign(tick,deadline[head])]
        slot,end={3:(prior,until),0:(head,tick+6+partial)}.get(status,(65535,0))
        check([idx,count,status,slot,end]==ref,(case,seq))
        tags[idx]=(ip,epoch,count)
        if status==0:
            directory[fid]=(end,slot)
            deadline[head]=end
            head=nxt(head)
        counts[status]+=1
    print('Python vs BMv2 vectors',case,n,[counts[k] for k in range(4)])
decl='''
    bit<1> eligible;
    action time_deltas() {
        dir_diff=h.ev.tick-old_until;
        slot_diff=h.ev.tick-busy_until;
    }
    table time_math {
        actions = { time_deltas; }
        const default_action = time_deltas();
        size = 1;
    }
    action mark_gate(bit<1> x) { eligible=x; }
    table gate_bit {
        key = { carry: exact; }
        actions = { mark_gate; }
        const default_action = mark_gate(1);
        size = 2;
        const entries = { 0: mark_gate(0); }
    }
    action use_head() {
        h.ev.result=0; h.ev.flow_slot=head_idx; h.ev.until_tick=proposed;
    }
    action deny_gate() {
        h.ev.result=1; h.ev.flow_slot=65535; h.ev.until_tick=0;
    }
    action deny_full() {
        h.ev.result=2; h.ev.flow_slot=65535; h.ev.until_tick=0;
    }
    action reuse_active() {
        h.ev.result=3; h.ev.flow_slot=old_slot; h.ev.until_tick=old_until;
    }
    table choose_slot {
        key = {
            dir_diff[31:31]: exact;
            eligible: exact;
            slot_diff[31:31]: exact;
        }
        actions = { use_head; deny_gate; deny_full; reuse_active; }
        size = 8;
        const default_action = deny_gate();
        const entries = {
'''
for key,status in sorted(lut.items()):
    act=['use_head','deny_gate','deny_full','reuse_active'][status]
    decl+=f'            {key}: {act}();\n'
decl+='        }\n    }\n'
for name,digest in [('admit','f84e3b182f5d57e4'),('admit_stats','4821c06ea8e7e473')]:
    s=Path(f'p4/tofino/v7/{name}.p4').read_text()
    check(sha256(s.encode()).hexdigest().startswith(digest),name+' V7 source mismatch')
    s=replace(s,' bit<16> next_pos;','')
    s=replace(s,'old=v; v=next_pos;', 'old=v; if (v==16w767) { v=0; } else { v=v+1; }')
    s=replace(s,'    apply {\n        tm.bypass_egress',decl+'    apply {\n        tm.bypass_egress')
    i=s.index('                    dir_diff=h.ev.tick-old_until;')
    j=s.index('                    set_cursor.execute',i)
    s=s[:i]+'''                    time_math.apply();
                    gate_bit.apply();
                    proposed=h.ev.tick+32w6;
                    if (h.ev.partial==1) { proposed=h.ev.tick+32w7; }
                    choose_slot.apply();
                } else if (h.ev.result==0) {
'''+s[j:]
    check('next_pos' not in s and s.count('{')==s.count('}'),name)
    Path(f'p4/tofino/v8/{name}.p4').write_text(s)
