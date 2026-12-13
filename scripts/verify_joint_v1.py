"""Independent integer reference for the v1model register and bin operations."""
from check_joint_v1 import fmt,request,check,Path
from zlib import crc32
d=Path('results/experiment3/bmv2/joint_v1')
dt={}
for line in (d/'entries.txt').read_text().splitlines():
    a=line.split()
    dt[tuple(map(int,a[3:10]))]=int(a[-1])
for case in range(3):
    slots=[0]*768
    owners=[0]*768
    directory={}
    src={}
    head=0
    alarms=0
    for vec in fmt.iter_unpack((d/f'case{case}.bin').read_bytes()):
        wire=request(fmt.pack(*vec))
        seq,ip,epoch,fid,tick,part,op,pk,mx,ns,sy,ak,fn,*_=fmt.unpack(wire[14:])
        u,s=directory.get(fid,(0,0))
        if op==0:
            j=crc32(ip)%256
            old,ep,v=src.get(j,(ip,epoch,0))
            v=min(65535,1+((v>>min(epoch-ep,16)) if old==ip else 0))
            src[j]=(ip,epoch,v)
            if u>tick: code=3
            elif v<2: code,u,s=1,0,65535
            elif slots[head]>tick: code,u,s=2,0,65535
            else:
                code,u,s=0,tick+6+part,head
                directory[fid]=(u,s)
                slots[s]=u
                owners[s]=seq
                head=(head+1)%768
            ans=[j,v,code,s,u,*([0]*7),255,0]
        elif u==tick and owners[s]==seq:
            assert 0<pk<=65535 and 0<=ns<35_000_000_000
            x=ns<<16
            g=pk-1
            ia=0 if not g or not ns else 1+sum(x>g*k for k in (663887904000,808099872000,3475516032000))+sum(x>=g*k for k in (97190424576000,232988336128000))
            bins=(int(pk>18),int(mx>245)+int(mx>255),sum(ns>k for k in (17545001,56117501,2937711232,3020577663,3030318720)),ia,int(sy>3),sum(ak>k for k in (0,2,8)),min(2,fn))
            y=dt[bins]
            alarms+=y
            ans=[0,0,4,0,0,*bins,y,y]
        else:
            ans=[0,0,5,0,0,*([0]*7),255,0]
        check(fmt.pack(*vec),wire[:14]+fmt.pack(*vec[:13],*ans))
    print('Integer reference OK',case,'alarms',alarms)
