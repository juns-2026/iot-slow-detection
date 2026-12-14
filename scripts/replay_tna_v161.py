import csv,gzip,socket,zlib
from pathlib import Path
from collections import defaultdict
root=Path('results/experiment3')
def read(name):
 with gzip.open(root/name,'rt') as f:yield from csv.DictReader(f)
events=defaultdict(list);truth=defaultdict(list)
for x in read('slot_test_v1/slot_test_events.csv.gz'):
 c=1 if x['source_pcap']=='BenignTraffic.pcap' else 1+int(x['segment'])
 events[c].append((int(x['timestamp_ns']),socket.inet_aton(x['src_ip'])))
for x in read('close_v15_e5l8zikv/trace.csv.gz'):
 if x['event']=='syn':truth[int(x['case'])].append((int(x['ns']),int(x['count'])))
def update(p,t,same):
 d=t-(p>>16)
 if not 0<=t<=65535 or d<0:raise ValueError('epoch range/order')
 v=(p&65535)>>d if same and d<16 else 0
 return (t<<16)|min(65535,v+1)
for c,n in enumerate([4887,24071,1648],1):
 table={};seq=events[c];base=seq[0][0]//10**10;hits=0
 assert len(seq)==len(truth[c])==n
 for (ns,addr),(t,v) in zip(seq,truth[c]):
  k=zlib.crc32(addr)&255
  tag,p=table.get(k,(None,0))
  epoch=ns//10**10-base
  p=update(p,epoch,tag==addr)
  assert (ns,p&65535)==(t,v)
  table[k]=addr,p
  hits+=v>=2
 print(c,n,'matched, hits',hits,'last relative epoch',epoch)
for t in (0,1,15,16,65535):
 for v in (0,1,2,32768,65534,65535):
  for same in (True,False):
   assert update(v,t,same)&65535==min(65535,1+((v>>t) if same else 0))
try:update(0,65536,True)
except ValueError:pass
else:raise ValueError('wrap accepted')
print('PASS 30606 events and boundary checks')
