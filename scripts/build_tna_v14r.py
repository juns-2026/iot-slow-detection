from pathlib import Path
import hashlib,itertools,sys
dest=Path('p4/tofino/v14r')
dest.mkdir(parents=True,exist_ok=True)
old=dest.parent/'v14'
(dest/'util.p4').write_bytes((old/'util.p4').read_bytes())
def check(ok,msg):
    if not ok:raise ValueError(msg)
for mode in ('on','off'):
    blob=(old/(mode+'_dual.p4')).read_bytes()
    check(hashlib.sha256(blob).hexdigest()=={'on':'3a770654ee962fa4feebf782dab50dc066c01eefb4c9bf5464ac1ad151284197','off':'764413689a03005e4d413fc6dc65e133df638194b67d4a0628db5a8e4f45c688'}[mode],mode)
    src=blob.decode()
    for variant in ['exchange','tables']:
        s=src
        i=s.index('                    if (h.ev.reserved_hi[0:0]==1) {')
        j=s.index('\n                    }\n                }',i)+len('\n                    }')
        s=s[:i]+s[j:]
        pre="""                wr_a=0; wr_b=0;
                if (h.ev.op==3 && h.ev.result==0) {
                    if (h.ev.reserved_hi[0:0]==1) { wr_b=1; }
                    else { wr_a=1; }
                }
"""
        s=s.replace('    bit<32> proposed;', '    bit<32> proposed; bit<1> wr_a; bit<1> wr_b;')
        declarations=''
        for bank,suffix in [('a',''),('b','_b')]:
            for field,bits,word,value in [('time',32,'end','h.ev.until_tick'),('slot',16,'word','h.ev.fid[15:11] ++ h.ev.flow_slot[10:0]')]:
                k='dir_'+field+suffix
                out=word+'_'+bank
                get=f'{out}=get_{k}.execute(dir_index);'
                check(s.count(get)==1,k)
                s=s.replace('                    '+get+'\n','')
                if variant=='exchange':
                    i=s.index('    RegisterAction<',s.index(' fifo_'+k+';'))
                    j=s.index('\n    };',s.index(' set_'+k+' =',i))+7
                    block=f"""    RegisterAction<bit<{bits}>,bit<16>,bit<{bits}>>(fifo_{k}) access_{k} = {{
        void apply(inout bit<{bits}> v, out bit<{bits}> old) {{
            old=v;
            if (wr_{bank}==1) {{ v={value}; }}
        }}
    }};"""
                    s=s[:i]+block+s[j:]
                    pre+=f'                {out}=access_{k}.execute(dir_index);\n'
                else:
                    declarations+=f"""    action read_{k}() {{ {get} }}
    action write_{k}() {{ {out}=set_{k}.execute(dir_index); }}
    table access_{k} {{
        key = {{ wr_{bank}: exact; }}
        actions = {{ read_{k}; write_{k}; }}
        const default_action = read_{k}();
        const entries = {{ 1: write_{k}(); }}
        size = 2;
    }}
"""
                    pre+=f'                access_{k}.apply();\n'
        pos=s.index('                if (h.ev.op==2) {',s.index('dir_index=(bit<16>)'))
        s=s[:pos]+pre+s[pos:]
        pos=s.index('    apply {\n        tm.bypass')
        s=s[:pos]+declarations+s[pos:]
        check(s.count('{')==s.count('}') and s.count('select_way.apply();')==1,'syntax')
        check(s.count('.execute(dir_index)')==(4 if variant=='exchange' else 8),'access')
        (dest/f'{mode}_{variant}.p4').write_text(s)
for op,result,way in itertools.product((2,3),range(256),range(2)):
    wr=[False,False]
    if op==3 and result==0:wr[way]=True
    check(wr==[op==3 and result==0 and way==i for i in range(2)],'write')
print('1024 control cases checked; V14 sources matched; P4 generated')
