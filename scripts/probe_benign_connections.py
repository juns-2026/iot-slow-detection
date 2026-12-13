import csv
from collections import Counter
from datetime import datetime
from pathlib import Path

# 直接复用上一份脚本的连接状态计算逻辑。
from probe_slow_connections import Probe, packets, read_db, NS

pcap = Path("data/cic_iot_2023/raw/pcap/BenignTraffic.pcap")
output = Path("results/experiment3/benign_connection_probe.csv")

# 以只读方式读取正常训练段。
with read_db("BenignTraffic.sqlite") as db:
    bounds = db.execute("""
        SELECT DISTINCT start_utc, end_utc
        FROM flows
        WHERE split = 'train'
    """).fetchall()

    if len(bounds) != 1:
        raise SystemExit("正常训练段数量与预期不同")

    start_text, end_text = bounds[0]

    rows = db.execute("""
        SELECT src_ip, src_port, dst_ip, dst_port, first_ns
        FROM flows
        WHERE split = 'train' AND protocol = 'TCP'
    """).fetchall()

if len(rows) != 69986:
    raise SystemExit(f"预期69986条TCP流，实际{len(rows)}条")

start = int(datetime.fromisoformat(start_text).timestamp()) * NS
end = int(datetime.fromisoformat(end_text).timestamp()) * NS
cut = start + (end - start) * 4 // 5

# 根据每条单向流的首次出现时间划分统计组。
cohorts = [{}, {}]

for src, sport, dst, dport, first in rows:
    key = (src, sport, dst, dport)
    group = int(first >= cut)

    if key in cohorts[group]:
        raise SystemExit("存在重复五元组")

    cohorts[group][key] = "benign"

print(f"正常TCP单向流总计 {len(rows):,}")
print(f"拟合段 {len(cohorts[0]):,}")
print(f"验证段 {len(cohorts[1]):,}")

# 两个时间段分别维护连接状态。
probes = [
    Probe(start, cut, cohorts[0]),
    Probe(cut, end, cohorts[1])
]

print("开始读取正常抓包", flush=True)

for number, (now, key, flags, payload) in enumerate(
        packets(pcap, start, end), 1):

    probes[int(now >= cut)].add(now, key, flags, payload)

    if number % 100000 == 0:
        print(f"已处理 {number:,} 个TCP包", flush=True)

output.parent.mkdir(parents=True, exist_ok=True)
temp = output.with_suffix(".csv.tmp")

with temp.open("w", newline="") as stream:
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow([
        "role", "cohort",
        "prior_observed_long_sparse_connections", "samples"
    ])

    for role, probe in zip(("fit", "validation"), probes):
        probe.advance(probe.end)

        total = len(probe.cohorts)
        observed = probe.coverage["benign", "scheduled"]
        near_end = probe.coverage["benign", "too_near_end"]

        histogram = {
            value: count
            for (group, value), count in probe.values.items()
            if group == "benign"
        }

        if sum(histogram.values()) != observed:
            raise SystemExit("观测数量与计划数量不一致")

        nonzero = observed - histogram.get(0, 0)

        print(f"\n{role} | 正常训练数据")
        print(f"原始单向流 {total:,}")
        print(f"已观测 {observed:,}")
        print(f"临近段尾 {near_end:,}")
        print(f"未匹配起始SYN {total-observed-near_end:,}")

        if observed:
            print(f"特征非零 {nonzero:,} | {nonzero/observed:.2%}")

            for threshold in (1, 2, 5, 10, 20, 50, 100):
                count = sum(
                    n for value, n in histogram.items()
                    if value >= threshold
                )
                print(
                    f"连接数≥{threshold} | "
                    f"{count:,}/{observed:,} | "
                    f"{count/observed:.2%}"
                )

        for value, count in sorted(histogram.items()):
            writer.writerow([role, "benign", value, count])

temp.replace(output)
print(f"\n已保存 {output}")
