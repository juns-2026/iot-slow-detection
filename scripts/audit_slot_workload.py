import csv
import heapq
from collections import Counter
from pathlib import Path
from datetime import datetime

import dpkt

from probe_slow_connections import packets, NS, AGE, STEP

RAW = Path("data/cic_iot_2023/raw/pcap")
OUT = Path("results/experiment3/slot_workload")
OUT.mkdir(parents=True, exist_ok=True)

manifest = Path("records/pcap_time_split_draft.csv")

# 本轮首先验证正常和SlowLoris两个场景。
names = [
    "BenignTraffic.pcap",
    "DDoS-SlowLoris.pcap"
]

with manifest.open(newline="", encoding="utf-8-sig") as f:
    plan = list(csv.DictReader(f))


def simulate(name, role, start, end):
    # active 保存当前仍占用详细记录的五元组。
    active = {}

    # 使用最小堆，按判定时间回收记录。
    expiry = []

    # 统计每个源当前占用了多少详细记录。
    per_source = Counter()

    sources = set()
    occupancy = Counter()

    total_packets = 0
    syn_packets = 0
    allocations = 0
    repeated = 0
    released = 0

    peak = 0
    peak_source_slots = 0
    peak_sources = 0
    peak_time = None

    previous = start

    print(f"\n开始回放 {name} | {role}", flush=True)

    for now, key, flags, payload in packets(RAW / name, start, end):
        total_packets += 1

        if total_packets % 200000 == 0:
            print(
                f"  已处理 {total_packets:,} 个TCP包"
                f" | 当前占用 {len(active):,}"
                f" | 峰值 {peak:,}",
                flush=True
            )

        # 回收当前时刻之前到期的所有记录。
        while expiry and expiry[0][0] <= now:
            deadline, old_key = heapq.heappop(expiry)

            occupancy[len(active)] += deadline - previous
            previous = deadline

            del active[old_key]

            src = old_key[0]
            per_source[src] -= 1

            if per_source[src] == 0:
                del per_source[src]

            released += 1

        occupancy[len(active)] += now - previous
        previous = now

        # 连接申请事件采用初始SYN观测。
        syn = bool(flags & dpkt.tcp.TH_SYN)
        ack = bool(flags & dpkt.tcp.TH_ACK)

        if not syn or ack:
            continue

        syn_packets += 1

        src = key[0]
        sources.add(src)

        # 已经持有详细记录的五元组不重复申请。
        if key in active:
            repeated += 1
            continue

        # 只在申请时依据当前时刻计算到期时间。
        offset = now + AGE - start
        deadline = start + (offset + STEP - 1) // STEP * STEP

        active[key] = deadline
        heapq.heappush(expiry, (deadline, key))

        allocations += 1
        per_source[src] += 1

        if len(active) > peak:
            peak = len(active)
            peak_time = now

        peak_source_slots = max(
            peak_source_slots,
            per_source[src]
        )

        peak_sources = max(
            peak_sources,
            len(per_source)
        )

    # 将时间推进到本段结束，统计最后一段占用。
    while expiry and expiry[0][0] <= end:
        deadline, old_key = heapq.heappop(expiry)

        occupancy[len(active)] += deadline - previous
        previous = deadline

        del active[old_key]
        released += 1

    occupancy[len(active)] += end - previous

    # 对统计结果进行守恒检查。
    if allocations != released + len(active):
        raise ValueError("状态申请与回收数量不一致")

    if syn_packets != allocations + repeated:
        raise ValueError("SYN事件计数不一致")

    if sum(occupancy.values()) != end - start:
        raise ValueError("状态占用时间累计异常")

    average = sum(
        slots * duration
        for slots, duration in occupancy.items()
    ) / (end - start)

    # 计算按实际持续时间加权的占用分位数。
    def quantile(q):
        cumulative = 0

        for slots, duration in sorted(occupancy.items()):
            cumulative += duration
            if cumulative >= q * (end - start):
                return slots

        return peak

    result = {
        "pcap": name,
        "role": role,
        "tcp_packets": total_packets,
        "syn_packets": syn_packets,
        "source_ips": len(sources),
        "allocations": allocations,
        "repeat_syn": repeated,
        "released": released,
        "remaining": len(active),
        "mean_slots": round(average, 3),
        "p50_slots": quantile(0.50),
        "p95_slots": quantile(0.95),
        "p99_slots": quantile(0.99),
        "peak_slots": peak,
        "peak_active_sources": peak_sources,
        "peak_single_source_slots": peak_source_slots,
        "peak_time_ns": peak_time
    }

    print(f"\n{name} | {role} 核对完成")
    print(f"TCP包数：{total_packets:,}")
    print(f"初始SYN包数：{syn_packets:,}")
    print(f"源IP数量：{len(sources):,}")
    print(f"累计申请记录：{allocations:,}")
    print(f"持有状态期间的重复申请：{repeated:,}")
    print(f"累计超时回收：{released:,}")
    print(f"段末仍占用：{len(active):,}")
    print(f"平均占用：{average:.2f}")
    print(f"占用中位数：{quantile(0.50):,}")
    print(f"占用P95：{quantile(0.95):,}")
    print(f"占用P99：{quantile(0.99):,}")
    print(f"峰值占用：{peak:,}")
    print(f"峰值活跃源数：{peak_sources:,}")
    print(f"单源最大同时占用：{peak_source_slots:,}")

    return result


results = []

for name in names:
    rows = [
        row for row in plan
        if row["source_pcap"] == name
        and row["split"] == "train"
    ]

    if len(rows) != 1:
        raise ValueError(f"{name} 训练段数量异常")

    row = rows[0]

    start = int(datetime.fromisoformat(
        row["start_utc_inclusive"]
    ).timestamp()) * NS

    end = int(datetime.fromisoformat(
        row["end_utc_exclusive"]
    ).timestamp()) * NS

    cut = start + (end - start) * 4 // 5

    # 完全沿用此前拟合段与验证段的时间范围。
    results.append(simulate(name, "fit", start, cut))
    results.append(simulate(name, "validation", cut, end))


target = OUT / "full_state_workload.csv"
temp = target.with_suffix(".csv.tmp")

with temp.open("w", newline="") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=list(results[0]),
        lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows(results)

temp.replace(target)

print(f"\n全量状态占用统计已保存：{target}")
