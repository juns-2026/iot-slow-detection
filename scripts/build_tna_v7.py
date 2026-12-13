from pathlib import Path
import struct,zlib,json,collections
root=Path('results/experiment3')
def check(x,m):
    if not x:raise ValueError(m)
for name in ['gate','gate_stats']:
    f=root/f'tofino/tna_v6_3MoYuq/{name}/pipe/context.json'
    regs={t['name']:t['size'] for t in json.loads(f.read_text())['tables'] if t['table_type']=='stateful'}
    check(sorted(regs.values())==[256]*3+[768]*7*(name=='gate_stats'),regs)
    print('V6',name,'register depths',sorted(regs.values()))
fmt=struct.Struct('!I4sIHIBBHBHI')
for case,n in enumerate([774,4887,24071,1648]):
    data=(root/f'bmv2/slot_fifo_v1/case{case}.bin').read_bytes()
    check(len(data)==n*fmt.size,case)
    tags={}; directory={}; expires=[0]*768; head=0
    summary=collections.Counter()
    for seq,ip,epoch,fid,tick,partial,*ref in fmt.iter_unpack(data):
        check(fid<32768 and partial<=1 and tick+7<2**31,seq)
        idx=zlib.crc32(ip)&255
        tag,prev,c=tags.get(idx,(None,0,0))
        check(epoch>=prev,seq)
        count=min(65535,1+((c>>min(16,epoch-prev)) if tag==ip else 0))
        old,slot=directory.get(fid,(0,65535))
        if old>tick:status,until=3,old
        elif count<2:status,slot,until=1,65535,0
        elif expires[head]>tick:status,slot,until=2,65535,0
        else:status,slot,until=0,head,tick+6+partial
        check(ref==[idx,count,status,slot,until],(case,seq,ref))
        tags[idx]=(ip,epoch,count)
        if status==0:
            expires[slot]=until
            directory[fid]=(until,slot)
            head=(slot+1)%768
        summary[status]+=1
    print('case',case,'Python vs BMv2 vectors',n,[summary[i] for i in range(4)])
def sub(s,a,b):
    check(s.count(a)==1,a)
    return s.replace(a,b)
parser='''
    state valid_fid {
        transition select(h.ev.fid[15:15],h.ev.op) {
            (0,2): valid_event;
            (0,3): check_result;
            default: accept;
        }
    }
    state check_result {
        transition select(h.ev.result) {
            0: commit_slot;
            1: valid_event;
            2: valid_event;
            3: valid_event;
            default: accept;
        }
    }
    state commit_slot {
        transition select(h.ev.flow_slot) {
            16w0 &&& 16w65024: valid_event;
            16w512 &&& 16w65280: valid_event;
            default: accept;
        }
    }
'''
decl='''
    bit<16> head_idx; bit<16> old_slot;
    bit<32> old_until; bit<32> busy_until;
    bit<32> dir_diff; bit<32> slot_diff;
    bit<32> proposed; bit<16> next_pos;
'''
for r,w,n in [('cursor',16,1),('expiry',32,768),('dir_slot',16,32768),('dir_time',32,32768)]:
    t=f'bit<{w}>'
    decl+=f'''
    Register<{t},bit<16>>({n},{w}w0) fifo_{r};
    RegisterAction<{t},bit<16>,{t}>(fifo_{r}) get_{r} = {{
        void apply(inout {t} v, out {t} old) {{ old=v; }}
    }};
'''
    x={'cursor':'next_pos','expiry':'h.ev.until_tick','dir_time':'h.ev.until_tick','dir_slot':'h.ev.flow_slot'}[r]
    decl+=f'''    RegisterAction<{t},bit<16>,{t}>(fifo_{r}) set_{r} = {{
        void apply(inout {t} v, out {t} old) {{ old=v; v={x}; }}
    }};
'''
logic='''                    head_idx=get_cursor.execute(16w0);
                    busy_until=get_expiry.execute(head_idx);
                    old_slot=get_dir_slot.execute(h.ev.fid);
                    old_until=get_dir_time.execute(h.ev.fid);
                    dir_diff=h.ev.tick-old_until;
                    slot_diff=h.ev.tick-busy_until;
                    proposed=h.ev.tick+32w6;
                    if (h.ev.partial==1) { proposed=h.ev.tick+32w7; }
                    h.ev.flow_slot=65535;
                    h.ev.until_tick=0;
                    if (dir_diff[31:31]==1) {
                        h.ev.result=3;
                        h.ev.flow_slot=old_slot;
                        h.ev.until_tick=old_until;
                    } else if (carry==0) {
                        h.ev.result=1;
                    } else if (slot_diff[31:31]==1) {
                        h.ev.result=2;
                    } else {
                        h.ev.result=0;
                        h.ev.flow_slot=head_idx;
                        h.ev.until_tick=proposed;
                    }
                } else if (h.ev.result==0) {
                    next_pos=h.ev.flow_slot+16w1;
                    if (h.ev.flow_slot==767) { next_pos=0; }
                    set_cursor.execute(16w0);
                    set_expiry.execute(h.ev.flow_slot);
                    set_dir_slot.execute(h.ev.fid);
                    set_dir_time.execute(h.ev.fid);'''
for name,new in [('gate','admit'),('gate_stats','admit_stats')]:
    s=Path(f'p4/tofino/v6/{name}.p4').read_text()
    s=sub(s,'2: valid_event;\n            3: valid_event;', '2: valid_fid;\n            3: valid_fid;')
    s=sub(s,'    state check_slot {',parser+'    state check_slot {')
    s=sub(s,'    Hash<bit<32>>',decl+'    Hash<bit<32>>')
    s=sub(s,'                    h.ev.result=0;\n                    if (carry==0) { h.ev.result=1; }',logic)
    check(s.count('{')==s.count('}'),new)
    Path(f'p4/tofino/v7/{new}.p4').write_text(s)
