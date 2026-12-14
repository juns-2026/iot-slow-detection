from pathlib import Path
p=Path('p4/tofino/v14r')
q=p.parent/'v14i';q.mkdir(exist_ok=True)
(q/'util.p4').write_bytes((p/'util.p4').read_bytes())
for mode in ['on','off']:
    s=(p/(mode+'_exchange.p4')).read_text()
    old='bit<1> wr_a; bit<1> wr_b;'
    if s.count(old)!=1 or s.count('wr_a=0; wr_b=0;')!=1:raise ValueError(mode)
    (q/(mode+'_init.p4')).write_text(s.replace(old,'bit<1> wr_a = 0; bit<1> wr_b = 0;'))
