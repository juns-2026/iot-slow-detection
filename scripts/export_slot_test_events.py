import csv
import gzip
from pathlib import Path
from datetime import datetime

import dpkt

from probe_slow_connections import packets, NS

raw = Path("data/cic_iot_2023/raw/pcap")
out = Path("results/experiment3/slot_test_v1")

# 读取实验一已经确定的时间划分。
with open(
    "records/pcap_time_split_draft.csv",
    encoding="utf-8-sig",
    newline=""
) as f:
    plan = list(csv.DictReader(f))

# 使用刚刚得到的正式测试结果进行核对。
expected = {
    ("BenignTraffic.pcap", 1): 4887,
    ("DDoS-SlowLoris.pcap", 1): 24071,
    ("DDoS-SlowLoris.pcap", 2): 1648,
}

target = out / "slot_test_events.csv.gz"
temporary = out / "slot_test_events.csv.gz.tmp"

total = 0

with gzip.open(
    temporary, "wt", encoding="utf-8", newline=""
) as stream:

    writer = csv.writer(stream, lineterminator="\n")

    writer.writerow([
        "source_pcap", "segment", "timestamp_ns",
        "src_ip", "src_port", "dst_ip", "dst_port"
    ])

    for name in [
        "BenignTraffic.pcap",
        "DDoS-SlowLoris.pcap"
    ]:

        rows = sorted(
            [
                r for r in plan
                if r["source_pcap"] == name
                and r["split"] == "test"
            ],
            key=lambda r: r["start_utc_inclusive"]
        )

        for segment, row in enumerate(rows, 1):

            start = int(datetime.fromisoformat(
                row["start_utc_inclusive"]
            ).timestamp()) * NS

            end = int(datetime.fromisoformat(
                row["end_utc_exclusive"]
            ).timestamp()) * NS

            print(
                f"\n开始读取 {name} 第{segment}段",
                flush=True
            )

            count = 0

            for number, (now, key, flags, payload) in enumerate(
                packets(raw / name, start, end), 1
            ):

                if number % 100000 == 0:
                    print(
                        f"已处理 {number:,} 个TCP包",
                        flush=True
                    )

                syn = bool(flags & dpkt.tcp.TH_SYN)
                ack = bool(flags & dpkt.tcp.TH_ACK)

                if syn and not ack:
                    writer.writerow([
                        name, segment, now, *key
                    ])
                    count += 1

            if count != expected[name, segment]:
                raise ValueError(
                    f"申请事件数量不一致：{name} "
                    f"第{segment}段，实际{count}"
                )

            total += count

            print(
                f"第{segment}段申请事件 "
                f"{count:,} 条，核对通过"
            )

if total != 30606:
    raise ValueError(f"总申请事件异常：{total}")

temporary.replace(target)

print(f"\n总申请事件：{total:,}")
print(f"已保存：{target}")
