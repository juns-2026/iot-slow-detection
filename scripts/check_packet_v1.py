"""Mininet link setup and isolated BMv2 header replay."""
import socket, struct, subprocess, sys, time, tempfile
from pathlib import Path
from contextlib import closing
from shutil import which

fmt=struct.Struct('!I4sIHIBBHHQHHHBHBHI9B')
ether=bytes.fromhex('02000000000202000000000188b5')
def request(vec):
    # Do not send any of the expected output fields.
    msg=bytearray(vec[:20]+bytes(37))
    if not msg[19]:
        msg[4:8]=bytes(4)
        msg.extend(vec[57:])
    return ether+msg
def check(vec,frame):
    if frame[:14]!=ether or frame[14:71]!=vec[:57]:
        raise RuntimeError(f'expected joint fields={fmt.unpack(vec[:57])} returned={frame[14:71].hex()}')
def ip(*args):
    subprocess.run(['ip',*args],check=True)
def main():
    root=Path('results/experiment3/bmv2/packet_v1').resolve()
    if {x for _,x in socket.if_nameindex()}!={'lo'}:
        raise RuntimeError('Run only inside unshare --net')
    ip('link','set','lo','up')
    # Mininet hosts in the isolated outer namespace, no external interfaces.
    from mininet.net import Mininet
    net=Mininet(controller=None,build=False)
    try:
        a,b,c=[net.addHost(name,inNamespace=False,ip=None) for name in ('tx','bm','rx')]
        net.addLink(a,b,intfName1='tx0',intfName2='in0')
        net.addLink(b,c,intfName1='out0',intfName2='rx0')
        for dev in ['tx0','in0','out0','rx0']: ip('link','set',dev,'up')
        print('Mininet links ready',flush=True)
        if sys.argv[1:] != ["--links"]: replay(root)
    finally:
        net.stop()
def replay(root):
    binary=which('simple_switch')
    if not binary: raise FileNotFoundError('simple_switch')
    with tempfile.TemporaryDirectory() as tmp:
        for case,decisions in enumerate([3438,22937,1358]):
            data=(root/f'case{case}.bin').read_bytes()
            n,rem=divmod(len(data),107)
            if rem or n<=decisions: raise ValueError('vector length')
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
                    cli=which('simple_switch_CLI')
                    if cli is None: raise RuntimeError('simple_switch_CLI not found')
                    entries=(root/'entries.txt').read_text()
                    # Reconstruct commands from bounded integer fields before passing to CLI.
                    cmds=[]
                    for line in entries.splitlines():
                        fields=line.split()
                        if len(fields)!=12 or fields[:3]!=['table_add','Classify.dt','Classify.vote'] or fields[-2]!='=>':
                            raise ValueError('unexpected CLI row')
                        vals=list(map(int,fields[3:10]))
                        label=int(fields[-1])
                        if any(v<0 or v>=b for v,b in zip(vals,[2,3,6,7,2,4,3])) or label not in [0,1]:
                            raise ValueError('entry out of range')
                        cmds.append('table_add Classify.dt Classify.vote '+' '.join(map(str,vals))+' => '+str(label))
                    if len(cmds)!=6048: raise ValueError('entry count')
                    print('Loading 6048 Planter entries',flush=True)
                    run=subprocess.run([cli,'--thrift-port','19090'],input=chr(10).join(cmds+['table_num_entries Classify.dt','']),
                        text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180,cwd=tmp)
                    errors=[x for x in run.stdout.splitlines() if 'error' in x.lower() or 'invalid' in x.lower() or 'unknown' in x.lower()]
                    if run.returncode or errors: raise RuntimeError(str(errors[:4])+run.stdout[-500:])
                    print(run.stdout[-150:],flush=True)
                    with closing(socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x88b5))) as rx, closing(socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3))) as tx:
                        rx.bind(('rx0',0x88b5)); tx.bind(('tx0',0)); rx.settimeout(3)
                        alarms=seen=0
                        for i in range(n):
                            vec=data[i*107:i*107+107]
                            tx.send(request(vec))
                            try: frame=rx.recv(2048)
                            except TimeoutError: raise RuntimeError(f'case {case}, seq {i+1} no reply, stopping without retry')
                            try: check(vec,frame)
                            except Exception:
                                print('Mismatch at',case,i+1,flush=True)
                                raise
                            seen+=vec[19]
                            alarms+=frame[70]

                            if (i+1)%25000==0: print('case',case,i+1,'/',n,flush=True)
                    if seen!=decisions or alarms!=[10,15390,769][case]: raise ValueError('decision totals')
                    print('PASS case',case,n,'actual alarms',alarms,flush=True)
                except BaseException:
                    print(log.read_text(errors='replace')[-1500:])
                    raise
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try: proc.wait(3)
                        except subprocess.TimeoutExpired: proc.kill(); proc.wait()
    print('PASS TCP base-header replay + 27733 decisions')
if __name__=='__main__': main()
