from pathlib import Path
path = Path("records/experiment_index.md")
text = path.read_text(encoding="utf-8")
if "(slot_replay.md)" not in text:
    with path.open("a", encoding="utf-8") as stream:
        stream.write("\n\n## 实验三 · TCP 状态申请回放\n\n- [内部验证、容量曲线与逻辑存储估算](slot_replay.md)\n")
