"""Standard library only. Executed in a fresh, isolated Linux network namespace."""
import socket, struct, subprocess, sys, time, tempfile
from pathlib import Path
from contextlib import closing
from shutil import which

fmt=struct.Struct('!I4sIHIBBHBHI')
ether=bytes.fromhex('02000000000202000000000188b5')
def request(vec):
    # Do not send any of the expected output fields.
    return (ether+vec[:19]+bytes(10)).ljust(60,b'\0')
def check(vec,frame):
    if frame[:14]!=ether or frame[14:43]!=vec:
        raise RuntimeError(f'expected seq,addr,epoch,fid,tick,partial,slot,count,status,flow_slot,until={fmt.unpack(vec)} returned={frame[14:43].hex()}')
def ip(*args):
    subprocess.run(['ip',*args],check=True)
def main():
    root=Path('results/experiment3/bmv2/slot_fifo_v1').resolve()
    if {x for _,x in socket.if_nameindex()}!={'lo'}:
        raise RuntimeError('Run only inside unshare --net')
    ip('link','set','lo','up')
    for a,b in [('tx0','in0'),('out0','rx0')]:
        ip('link','add',a,'type','veth','peer','name',b)
        for dev in [a,b]:
            ip('link','set',dev,'up')
    binary=which('simple_switch')
    if not binary: raise FileNotFoundError('simple_switch')
    with tempfile.TemporaryDirectory() as tmp:
        for case,n in enumerate([774,4887,24071,1648]):
            data=(root/f'case{case}.bin').read_bytes()
            if len(data)!=n*29: raise ValueError('vector length')
            log=Path(tmp)/f'switch{case}.log'
            with log.open('wb') as f:
                proc=subprocess.Popen([binary,'-i','1@in0','-i','2@out0',
                    '--thrift-port','19090','--notifications-addr',f'ipc://{tmp}/n{case}.ipc',
                    str(root/'source.json')],cwd=tmp,stdout=f,stderr=subprocess.STDOUT)
                try:
                    for _ in range(100):
                        if proc.poll() is not None: raise RuntimeError('simple_switch exited')
                        try:
                            with socket.create_connection(('127.0.0.1',19090),.1): break
                        except OSError: time.sleep(.1)
                    else: raise RuntimeError('switch startup timeout')
                    time.sleep(.4)
                    with closing(socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x88b5))) as rx, closing(socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3))) as tx:
                        rx.bind(('rx0',0x88b5)); tx.bind(('tx0',0)); rx.settimeout(3)
                        for i in range(n):
                            vec=data[i*29:i*29+29]
                            tx.send(request(vec))
                            try: frame=rx.recv(2048)
                            except TimeoutError: raise RuntimeError(f'case {case}, seq {i+1} no reply, stopping without retry')
                            check(vec,frame)
                            if (i+1)%2000==0: print('case',case,i+1,'/',n,flush=True)
                    print('PASS case',case,n,flush=True)
                except BaseException:
                    print(log.read_text(errors='replace')[-1500:])
                    raise
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try: proc.wait(3)
                        except subprocess.TimeoutExpired: proc.kill(); proc.wait()
    print('PASS 30606 real events + 774 synthetic events')
if __name__=='__main__': main()
