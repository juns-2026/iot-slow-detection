from pathlib import Path
p=Path('records/experiment_index.md')
with p.open('a',encoding='utf-8') as out:
    for name,title in [('slot_replay','TCP 状态申请与容量回放'),('source_budget_v1','源表容量与哈希取位敏感性')]:
        if f'({name}.md)' not in p.read_text(encoding='utf-8'):
            out.write(f'\n- [实验三 · {title}]({name}.md)\n')
            out.flush()
