from pathlib import Path
d=Path('p4/tofino/v14u')
d.mkdir(parents=True,exist_ok=True)
p=d.parent/'v14t'
(d/'util.p4').write_bytes((p/'util.p4').read_bytes())
for mode in ['on','off']:
    s=(p/f'{mode}_tables.p4').read_text()
    for suffix in ['time','slot','time_b','slot_b']:
        k='dir_'+suffix
        a=f"""        actions = {{ read_{k}; write_{k}; }}
        const default_action = read_{k}();
        const entries = {{ 1: write_{k}(); }}"""
        b=f"""        actions = {{ read_{k}; write_{k}; NoAction; }}
        const default_action = NoAction();
        const entries = {{ 0: read_{k}(); 1: write_{k}(); }}"""
        if s.count(a)!=1:raise ValueError(k)
        s=s.replace(a,b)
    if s.count('0: read_dir_')!=4 or s.count('1: write_dir_')!=4:raise ValueError(mode)
    (d/f'{mode}_explicit.p4').write_text(s)
    print(mode,'4 tables, 8 explicit entries')
