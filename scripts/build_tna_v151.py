from pathlib import Path
p=Path('p4/tofino/v14u')
q=p.parent/'v151';q.mkdir(exist_ok=True)
(q/'util.p4').write_bytes((p/'util.p4').read_bytes())
for m in ('off','on'):
    s=(p/(m+'_explicit.p4')).read_text()
    for suffix,v in [('time','end_a'),('slot','word_a'),('time_b','end_b'),('slot_b','word_b')]:
        name='dir_'+suffix
        i=s.index('    action read_'+name+'()')
        s=s[:i]+f'    action zero_{name}() {{ {v}=0; }}\n'+s[i:]
        a=f'write_{name}; NoAction; }}\n        const default_action = NoAction();'
        if s.count(a)!=1:raise ValueError(name)
        s=s.replace(a,f'write_{name}; zero_{name}; }}\n        const default_action = zero_{name}();')
    (q/(m+'_zero.p4')).write_text(s)
prefix=s[:s.index('        transition select(h.ev.op)')]
suffix=s[s.index('control Emit('):]
ctrl=s[s.index('control Classify('):s.index('    bit<16> dir_index;')]
body="""        transition select(h.ev.op) {
            2: ok;
            3: check;
            4: check;
            default: accept;
        }
    }
    state check {
        transition select(h.ev.flow_slot[15:10]) { 0: ok; default: accept; }
    }
    state ok { m.initialized=1; transition accept; }
}
"""+ctrl+"""
    bit<8> idx;
    bit<32> word;
    bit<32> mask;
    Register<bit<8>,bit<8>>(1,8w0) cursor;
    RegisterAction<bit<8>,bit<8>,bit<8>>(cursor) rotate = {
        void apply(inout bit<8> v,out bit<8> old) {
            old=v;
            if (v==31) { v=0; } else { v=v+1; }
        }
    };
    Register<bit<32>,bit<8>>(32,32w0xffffffff) bitmap;
    RegisterAction<bit<32>,bit<8>,bit<32>>(bitmap) inspect = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<8>,bit<32>>(bitmap) take = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=v & mask; }
    };
    RegisterAction<bit<32>,bit<8>,bit<32>>(bitmap) release_bit = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=v | mask; }
    };
    action make_mask(bit<32> x) { mask=x; }
    table masks {
        key = { h.ev.op: exact; h.ev.flow_slot[4:0]: exact; }
        actions = { make_mask; }
        size = 64;
        const default_action = make_mask(0);
        const entries = {
"""
for i in range(32):
    body+=f'            (3,{i}): make_mask(32w{0xffffffff^(1<<i)});\n            (4,{i}): make_mask(32w{1<<i});\n'
body+="""        }
    }
    action choose(bit<5> b) { h.ev.flow_slot=6w0 ++ idx[4:0] ++ b; h.ev.result=0; }
    action empty_word() { h.ev.flow_slot=65535; h.ev.result=2; }
    table priority_bit {
        key = { word: ternary; }
        actions = { choose; empty_word; }
        size = 32;
        const default_action = empty_word();
        const entries = {
"""
for i in range(32):
    body+=f'            32w{1<<i} &&& 32w{(2<<i)-1}: choose({i});\n'
body+="""        }
    }
    apply {
        tm.bypass_egress=1; tm.ucast_egress_port=2;
        if (fp.parser_err==0 && h.ev.isValid() && ig.ingress_port==1 && m.initialized==1) {
            if (h.ev.op==2) {
                idx=rotate.execute(8w0);
                word=inspect.execute(idx);
                priority_bit.apply();
            } else {
                idx=(bit<8>)h.ev.flow_slot[9:5];
                masks.apply();
                if (h.ev.op==3) { word=take.execute(idx); }
                else { word=release_bit.execute(idx); }
            }
            h.ev.reserved_hi=word;
        } else { dp.drop_ctl=1; }
    }
}
"""
(q/'bitmap.p4').write_text(prefix+body+suffix)
for i in range(1024):
    b=i%32
    assert ((i>>5)<<5|b)==i
    word=0xffffffff^(1<<b)
    assert word|(1<<b)==0xffffffff
for w in [0,0xffffffff]+[1<<i for i in range(32)]+list(range(65536)):
    hits=[i for i in range(32) if w&((2<<i)-1)==1<<i]
    assert hits==([] if not w else [(w&-w).bit_length()-1])
print('1024 slot indices and 65570 word checks passed')
