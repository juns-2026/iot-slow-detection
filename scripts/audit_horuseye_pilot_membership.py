import ast
import csv
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path

import pandas as pd

pilot = Path("results/horuseye/pilot")
uri = "file:results/scenario_flow_features/all/reviewed_flows.sqlite?mode=ro"

# 只读取 SlowLoris 小切片所在原测试段的审核标签。
when = "2022-11-03T20:51:01+00:00"
with closing(sqlite3.connect(uri, uri=True)) as db:
    candidates = set(db.execute("""
        SELECT src_ip, src_port, dst_ip, dst_port, protocol
        FROM reviewed_flows
        WHERE source_pcap = 'DDoS-SlowLoris.pcap' AND split = 'test'
          AND start_utc <= ? AND end_utc > ?
          AND evaluation_label = 'DDOS-SLOWLORIS'
    """, (when, when)))
if not candidates:
    raise SystemExit("SlowLoris 原测试段没有读到审核五元组")

def reconstruct(frame):
    # 复现官方先拼 TCP、后拼 UDP 的顺序，以及删掉缺字段行的行为。
    packets = pd.concat([
        frame.loc[frame["protocol"] == 6],
        frame.loc[frame["protocol"] == 17],
    ]).dropna()
    active = {}
    completed = []
    skipped = 0

    for row in packets.itertuples(index=False):
        src = ".".join(str(int(getattr(row, f"srcAddr{i}"))) for i in range(1, 5))
        dst = ".".join(str(int(getattr(row, f"dstAddr{i}"))) for i in range(1, 5))
        proto = int(row.protocol)
        direction = (src, int(row.srcPort), dst, int(row.dstPort), proto)

        # 两个端点排序后组成双向键；每个成员仍然保存自己的方向。
        key = (proto, tuple(sorted(((src, direction[1]), (dst, direction[3])))))
        members = active.get(key)
        timestamp = float(row.time)
        if members and (timestamp - members[-1][0] > 1 or len(members) > 14):
            # 官方在这个分支结算旧突发，然后跳过当前触发包。
            completed.append(active.pop(key))
            skipped += 1
            continue
        active.setdefault(key, []).append((timestamp, int(row.length), direction))

    # 官方试跑打开了文件末尾结算。
    completed.extend(active.values())
    return len(packets), skipped, completed

for name in ("benign_train_10s", "slowloris_test_10s"):
    frame = pd.read_csv(pilot / f"{name}_decoded.csv")
    expected = pd.read_csv(pilot / f"{name}_bursts.csv")
    eligible, skipped, bursts = reconstruct(frame)

    if len(bursts) != len(expected):
        raise SystemExit(f"{name} 突发数不符：重建 {len(bursts)}，官方 {len(expected)}")

    rows = []
    groups = Counter()
    for number, members in enumerate(bursts, 1):
        official = expected.iloc[number - 1]
        first = members[0][2]
        lengths = sum(length for _, length, _ in members)
        actual = (first, len(members), lengths)
        reference = (tuple(ast.literal_eval(official["5-tuple"])),
                     int(official["pk_num"]), int(official["sum_len"]))
        if actual != reference:
            raise SystemExit(f"{name} 第 {number} 个突发不符：{actual} / {reference}")

        hits = sum(direction[:4] + ("TCP" if direction[4] == 6 else "UDP",)
                   in candidates for _, _, direction in members)
        if name == "benign_train_10s":
            hits, group = 0, "正常训练突发"
        elif hits == len(members):
            group = "成员全是审核候选方向"
        elif hits:
            group = "审核候选与其他方向混合"
        else:
            group = "无成员命中审核候选方向"
        groups[group] += 1
        rows.append((number, len(members), hits, group))

    if eligible != skipped + sum(len(members) for members in bursts):
        raise SystemExit(f"{name} 包数不闭合")

    path = pilot / f"{name}_membership.csv"
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(["burst_id", "packet_count", "candidate_packets", "membership"])
        writer.writerows(rows)

    print(f"{name} | 逐突发核对通过 {len(bursts):,} 个 | 边界跳过 {skipped:,} 包")
    for group, count in groups.items():
        print(f"  {group} | {count:,} 个")
