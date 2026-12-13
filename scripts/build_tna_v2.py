from pathlib import Path
import csv,gzip,bisect,json
root=Path('results/experiment3')
v=Path('p4/tofino/v2')
old=Path('p4/tofino/v1')
src=(old/'encoded.p4').read_text()
base=src[:src.index('    action vote')]
end=src[src.index('        } else { dp.drop_ctl'):]
table=src[src.index('    action vote'):src.index('    apply {')]
guard=src[src.index('    apply {'):src.index('            h.ev.prediction = 255;')]
# Separate input ABI: 32 low bits of the duration field carry integral microseconds.
guard=guard.replace('h.ev.fid < 32768 && h.ev.partial <= 1','h.ev.op == 1')
T=[663887904000,808099872000,3475516032000,97190424576000,232988336128000]
D=[17545001,56117501,2937711232,3020577663,3030318720]
M=35000000
def bounds(n):
    if n==1:return [M]*5
    return [min(M,(k*(n-1)-int(i>=3))//65536000) for i,k in enumerate(T)]
N=next(n for n in range(2,65536) if bounds(n)[0]==M)
bins={'packets':('pk',16,[18]),'maximum':('mx',16,[245,255]),'duration':('ns[31:0]',32,[x//1000 for x in D]),'syn':('sy',16,[3]),'ack':('ak',16,[0,2,8]),'fin':('fn',16,[0,1])}
def make_table(name,key,bits,limits):
    entries=[]
    lo=0
    for i,hi in enumerate(limits):
        while lo<=hi:
            step=min((lo & -lo) or (1<<bits),1<<((hi-lo+1).bit_length()-1))
            entries.append(f'            {bits}w{lo} &&& {bits}w{(1<<bits)-step}: put_{name}({i});')
            lo+=step
    return f'''
    action put_{name}(bit<8> x) {{ h.ev.{name}=x; }}
    table bin_{name} {{
        key = {{ h.ev.{key}: ternary; }}
        actions = {{ put_{name}; }}
        size = {len(entries)+1};
        const default_action = put_{name}({len(limits)});
        const entries = {{
'''+ '\n'.join(entries)+'\n        }\n    }\n'
decl=''.join(make_table(k,*b) for k,b in bins.items())
calls=''.join(f'            bin_{k}.apply();\n' for k in bins)
a='    bit<32> c0; bit<32> c1; bit<32> c2; bit<32> c3; bit<32> c4;\n'
a+='    bit<32> d0; bit<32> d1; bit<32> d2; bit<32> d3; bit<32> d4;\n'
a+='''
    action cuts(bit<32> a0,bit<32> a1,bit<32> a2,bit<32> a3,bit<32> a4) {
        c0=a0; c1=a1; c2=a2; c3=a3; c4=a4;
    }
    table thresholds {
        key = { h.ev.pk: exact; }
        actions = { cuts; }
        size = 4096;
        const default_action = cuts(35000000,35000000,35000000,35000000,35000000);
        const entries = {
'''
for n in range(1,N):
    a+=f"            {n}: cuts({','.join(map(str,bounds(n)))});\n"
a+='''        }
    }
    action assign_iat(bit<8> x) { h.ev.iat=x; }
    table iat_code {
        key = {
            h.ev.ns[31:0]: ternary;
            d0[31:31]: ternary;
            d1[31:31]: ternary;
            d2[31:31]: ternary;
            d3[31:31]: ternary;
            d4[31:31]: ternary;
        }
        actions = { assign_iat; }
        size = 16;
        const default_action = assign_iat(255);
        const entries = {
            (0,0,0,0,0,0): assign_iat(0);
'''
for i in range(6):
    a+=f"            (_, {','.join(['1']*i+['0']*(5-i))}): assign_iat({i+1});\n"
a+='        }\n    }\n'
# Avoid priority ambiguity for elapsed=0 by explicitly overriding the output.
a=a.replace('            (0,0,0,0,0,0): assign_iat(0);','').replace('            h.ev.ns[31:0]: ternary;','').replace('(_, ','(')
ia='            thresholds.apply();\n'+''.join(f'            d{i}=c{i}-h.ev.ns[31:0];\n' for i in range(5))+'''            iat_code.apply();
            if (h.ev.ns[31:0] == 0 || h.ev.pk == 1) { h.ev.iat=0; }
'''
for name,defs,body in [('iat_us',a,ia),('six_bins',decl,calls),('encoded_us',decl+a+table,calls+ia+'''            h.ev.prediction=255;
            dt.apply();
            h.ev.alarm=h.ev.prediction;
''')]:
    (v/(name+'.p4')).write_text(base+defs+guard+body+end)
# Two independent old-value exchanges, same index and write predicate. No FIFO arbitration.
decl=''
body=''
for field,w,x,y in [('expiry',32,'until_tick','tick'),('position',16,'flow_slot','pk')]:
    decl+=f'''
    Register<bit<{w}>,bit<16>>(32768,{w}w0) reg_{field};
    RegisterAction<bit<{w}>,bit<16>,bit<{w}>>(reg_{field}) swap_{field} = {{
        void apply(inout bit<{w}> val,out bit<{w}> prev) {{
            prev=val;
            if (h.ev.partial == 1) {{ val=h.ev.{x}; }}
        }}
    }};
'''
    body+=f'            h.ev.{y}=swap_{field}.execute(h.ev.fid);\n'
(v/'directory.p4').write_text(base+decl+guard.replace('h.ev.op == 1','h.ev.fid < 32768')+body+end)
entry={}
for line in (root/'bmv2/planter_v1/entries.txt').read_text().splitlines():
    r=line.split()
    entry[tuple(map(int,r[3:10]))]=int(r[-1])
if len(entry)!=6048: raise ValueError('Planter count')
def code(n,u):
    return 0 if not u or n==1 else 1+sum(((c-u)&0xffffffff)>>31 for c in bounds(n))
def ref(n,u):
    return 0 if not u or n==1 else 1+sum((u*65536000>k*(n-1) if i<3 else u*65536000>=k*(n-1)) for i,k in enumerate(T))
checks=0
for n in range(1,N+2):
    for u in {0,1,M,*[x+j for x in bounds(n) for j in (-1,0,1) if 0<=x+j<=M]}:
        if code(n,u)!=ref(n,u):raise ValueError((n,u))
        checks+=1
print('IAT boundary checks',checks,'saturation starts',N)
with gzip.open(root/'slot_test_v1/predictions.csv.gz','rt') as f:
    count=0
    for r in csv.DictReader(f):
        n,m,ns,s,b,t=[int(r[k]) for k in ['packet_count','max_frame_bytes','duration_ns','syn_count','ack_count','fin_count']]
        u,rem=divmod(ns,1000)
        if rem or not 0<=u<=M or not 1<=n<=65535: raise ValueError('outside domain')
        key=[bisect.bisect_left(lim,x) for (_,_,lim),x in zip(bins.values(),[n,m,u,s,b,t])]
        key.insert(3,code(n,u))
        if key[2]!=bisect.bisect_left(D,ns) or key[3]!=ref(n,u) or entry[tuple(key)]!=int(r['unlimited']): raise ValueError((key,r))
        count+=1
if count!=27733: raise ValueError(count)
print('Python reference matched',count)
