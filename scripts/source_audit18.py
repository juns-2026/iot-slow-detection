"""Paired source counts for frozen V18. No addresses are exported."""
from collections import Counter
import random
import pandas as pd
from freeze18 import D, prefix, require

engine = prefix('replay_tna_v18.py', '\nrows=[]')
events = pd.read_csv(D / 'slot_test_v1/slot_test_events.csv.gz')
meta = pd.read_csv(D / 'close_v15_e5l8zikv/summary.csv')
ref = pd.read_csv(D / 'budget_v18/per_seed.csv')
rows = []
for case in (1, 2, 3):
    segment = meta[meta.case == case].iloc[0]
    subset = events[(events.source_pcap == segment.pcap) & (events.segment == segment.segment)]
    ids = {}
    sequence = engine['tr'][case]
    fields = ['timestamp_ns', 'src_ip', 'src_port', 'dst_ip', 'dst_port']
    syn = [(t, ids.setdefault(tuple(key), len(ids)))
           for t, *key in subset[fields].itertuples(index=False, name=None)]
    require(syn == [(t, i) for t, i, event, _ in sequence if event == 'syn'], 'FID order')
    keys = list(ids)
    for seed in range(10):
        mapping = list(range(32768))
        random.Random(seed).shuffle(mapping)
        off, on = [engine['simulate'](sequence, mapping, flag, 'both', 4096, 2048)
                   for flag in (0, 1)]
        for group in (['normal'] if case == 1 else ['background', 'candidate']):
            sources, before, after = set(), set(), set()
            lost = Counter()
            n = old = new = added = 0
            for i, (label, vote) in engine['votes'][case, 'both'].items():
                if label != group:
                    continue
                src = keys[i][0]
                sources.add(src)
                n += 1
                a = vote and off[i] == 'admitted'
                b = vote and on[i] == 'admitted'
                if a:
                    before.add(src)
                    old += 1
                if b:
                    after.add(src)
                    new += 1
                if a and not b:
                    lost[src] += 1
                if b and not a:
                    added += 1
            rows.append(dict(case=case, seed=seed, group=group, n=n, n4=old, p4=new,
                             withdrawn=sum(lost.values()), added=added, sources=len(sources),
                             n4_sources=len(before), p4_sources=len(after), shared=len(before & after),
                             sources_with_withdrawals=len(lost), max_withdrawn=max(lost.values(), default=0)))
table = pd.DataFrame(rows)
for (seed, group), subset in table.groupby(['seed', 'group']):
    for model in ('n4', 'p4'):
        baseline = ref.query("module==@model and policy=='both' and seed==@seed and group==@group")
        require(subset[model].sum() == baseline.alerts.item(), 'alert count')
        require(subset.n.sum() == baseline.n.item(), 'sample count')
table.to_csv(D / 'budget_v18/source_audit.csv', index=False)
print(table.drop(columns=['seed','n4','p4','added']).drop_duplicates().to_string(index=False))
