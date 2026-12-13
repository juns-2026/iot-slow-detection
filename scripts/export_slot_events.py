import csv
import gzip
from pathlib import Path
from datetime import datetime
from collections import Counter

import dpkt

from probe_slow_connections import packets, NS

RAW = Path("data/cic_iot_2023/raw/pcap")
OUT = Path("results/experiment3/slot_workload")
OUT.mkdir(parents=True, exist_ok=True)

# 读取此前已经核查的原始时间切分。
with open(
    "records/pcap_time_split_draft.csv",
    newline="",
    encoding="utf-8-sig"
) as f:
    plan = list(csv.DictReader(f))

# 来自上一轮真实抓包的核查结果。
expected = {
    ("BenignTraffic.pcap", "fit"): (1576594, 35965),
    ("BenignTraffic.pcap", "validation"): (503903, 9300),
    ("DDoS-SlowLoris.pcap", "fit"): (1271282, 79565),
    ("DDoS-SlowLoris.pcap", "validation"): (305674, 12048)
}

target = OUT / "slot_events.csv.gz"
temporary = OUT / "slot_events.csv.gz.tmp"

tcp_counts = Counter()
syn_counts = Counter()

with gzip.open(
    temporary, "wt",
    encoding="utf-8",
    newline=""
) as stream:

    writer = csv.writer(stream, lineterminator="\n")

    writer.writerow([
        "source_pcap",
        "role",
        "timestamp_ns",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port"
    ])

    for name in [
        "BenignTraffic.pcap",
        "DDoS-SlowLoris.pcap"
    ]:
        rows = [
            r for r in plan
            if r["source_pcap"] == name
            and r["split"] == "train"
        ]

        if len(rows) != 1:
            raise ValueError("时间段数量异常")

        row = rows[0]

        start = int(datetime.fromisoformat(
            row["start_utc_inclusive"]
        ).timestamp()) * NS

        end = int(datetime.fromisoformat(
            row["end_utc_exclusive"]
        ).timestamp()) * NS

        cut = start + (end - start) * 4 // 5

        print(f"\n开始读取 {name}", flush=True)

        for number, (now, key, flags, payload) in enumerate(
            packets(RAW / name, start, end), 1
        ):
            role = "fit" if now < cut else "validation"
            group = (name, role)

            tcp_counts[group] += 1

            if number % 200000 == 0:
                print(
                    f"已处理 {number:,} 个TCP包",
                    flush=True
                )

            syn = bool(flags & dpkt.tcp.TH_SYN)
            ack = bool(flags & dpkt.tcp.TH_ACK)

            if not syn or ack:
                continue

            # 保留全部申请事件，不提前去重和筛选。
            writer.writerow([name, role, now, *key])
            syn_counts[group] += 1

if set(tcp_counts) != set(expected):
    raise ValueError("时间段分组不一致")

for group, values in expected.items():
    actual = (tcp_counts[group], syn_counts[group])

    if actual != values:
        raise ValueError(
            f"{group} 预期 {values}，实际 {actual}"
        )

    print(
        f"{group[0]} | {group[1]}"
        f" | TCP {actual[0]:,}"
        f" | 申请事件 {actual[1]:,}"
        f" | 核对通过"
    )

temporary.replace(target)

print(f"\n总申请事件：{sum(syn_counts.values()):,}")
print(f"文件大小：{target.stat().st_size / 1024**2:.2f} MB")
print(f"已保存：{target}")
