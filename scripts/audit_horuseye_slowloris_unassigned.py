import csv
from collections import Counter
from pathlib import Path

import extract_horuseye_bursts_batch as batch

# 单独保存归属核查，避免覆盖已经评分的批量突发表。
out = Path("results/horuseye/slowloris_membership_audit")
out.mkdir(parents=True, exist_ok=True)
batch.OUT = out
pcap = "DDoS-SlowLoris.pcap"
with batch.PLAN.open(newline="") as stream:
    segments = [(i, row) for i, row in enumerate(csv.DictReader(stream), 1)
                if row["source_pcap"] == pcap and row["role"] == "score"]
segments.sort(key=lambda item: item[1]["start_utc"])
if len(segments) != 2:
    raise SystemExit(f"预期两段 SlowLoris 测试，实际 {len(segments)} 段")

original_aggregate = batch.aggregate

def audit_aggregate(packet_rows, emit, candidates=None, benign=False):
    # 地址集合只用来解释归属，不参与模型预测。
    candidates = candidates or set()
    senders = {src for src, _, _, _, _ in candidates}
    targets = {dst for _, _, dst, _, _ in candidates}

    def audit_emit(direction, packets, size, label):
        src, sport, dst, dport, proto = direction
        reverse = (dst, dport, src, sport, proto)
        if label == "candidate":
            group = "candidate"
        elif reverse in candidates:
            # 同一双向键只有正、反两种方向。若已含正向，原逻辑就会纳入候选。
            group = "reviewed_connection_reverse_only"
        elif src in senders or dst in senders:
            group = "touches_reviewed_sender"
        elif src in targets or dst in targets:
            group = "touches_reviewed_target"
        else:
            group = "outside_reviewed_sender_and_target"
        emit(direction, packets, size, group)

    return original_aggregate(packet_rows, audit_emit, candidates, benign)

batch.aggregate = audit_aggregate
batch.process_capture(pcap, segments, batch.load_renderer())

# 先复核原评分分母，再明细统计未归属的原因。
expected = [(25826, 27258), (26037, 29659)]
groups = [
    "candidate",
    "reviewed_connection_reverse_only",
    "touches_reviewed_sender",
    "touches_reviewed_target",
    "outside_reviewed_sender_and_target",
]
summary = []
for (number, row), (wanted_candidate, wanted_unassigned) in zip(segments, expected):
    with (out / f"segment_{number:02d}.csv").open(newline="") as stream:
        counts = Counter(r["label"] for r in csv.DictReader(stream))
    unassigned = sum(counts[g] for g in groups[1:])
    if (counts["candidate"], unassigned) != (wanted_candidate, wanted_unassigned):
        raise SystemExit(f"第 {number} 段与原评分分母不一致：{dict(counts)}")
    for group in groups:
        summary.append([row["start_utc"], group, counts[group]])
        print(f"第 {number} 段 | {group} | {counts[group]:,}")

path = out / "summary.csv"
with path.open("w", newline="") as stream:
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(["start_utc", "membership", "bursts"])
    writer.writerows(summary)
print(f"两段分母核对通过，归属统计已保存：{path}")
