import csv
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import dpkt

# 复用上一轮已经运行通过的抓包读取函数。
from probe_slow_connections import (
    packets, read_db, reverse, NS, PCAP
)

pcap = Path("data/cic_iot_2023/raw/pcap") / PCAP
output = Path("results/experiment3/slow_connection_behavior.csv")

# 只读取实验一审核后的训练候选。
with read_db("reviewed_flows.sqlite") as db:
    bounds = db.execute("""
        SELECT DISTINCT start_utc, end_utc
        FROM reviewed_flows
        WHERE source_pcap = ?
          AND split = 'train'
    """, (PCAP,)).fetchall()

    if len(bounds) != 1:
        raise SystemExit("训练段数量异常")

    start_text, end_text = bounds[0]

    rows = db.execute("""
        SELECT src_ip, src_port, dst_ip, dst_port,
               first_ns, last_ns, packet_count
        FROM reviewed_flows
        WHERE source_pcap = ?
          AND split = 'train'
          AND protocol = 'TCP'
    """, (PCAP,)).fetchall()

start = int(datetime.fromisoformat(start_text).timestamp()) * NS
end = int(datetime.fromisoformat(end_text).timestamp()) * NS
cut = start + (end - start) * 4 // 5

# 按审核候选五元组建立索引。
candidates = {
    (src, sport, dst, dport): (first, last, count)
    for src, sport, dst, dport, first, last, count in rows
}

if len(candidates) != 69247 or len(rows) != len(candidates):
    raise SystemExit("候选流数量或五元组唯一性异常")

if any(reverse(key) in candidates for key in candidates):
    raise SystemExit("候选中出现正反方向同时入选的情况")

print(f"审核候选 {len(candidates):,} 条", flush=True)

# 每个候选五元组记录双向观测证据。
stats = defaultdict(Counter)
first_seen = {}
last_seen = {}
handshake = defaultdict(int)

for number, (now, key, flags, payload) in enumerate(
        packets(pcap, start, end), 1):

    if number % 100000 == 0:
        print(f"已处理 {number:,} 个TCP包", flush=True)

    if key in candidates:
        original = key
        client = True
    elif reverse(key) in candidates:
        original = reverse(key)
        client = False
    else:
        continue

    s = stats[original]

    if original not in first_seen:
        first_seen[original] = now
    last_seen[original] = now

    syn = bool(flags & dpkt.tcp.TH_SYN)
    ack = bool(flags & dpkt.tcp.TH_ACK)
    fin = bool(flags & dpkt.tcp.TH_FIN)
    rst = bool(flags & dpkt.tcp.TH_RST)

    if client:
        s["client_packets"] += 1
        s["client_payload"] += int(payload)
        s["client_fin"] += int(fin)
        s["client_rst"] += int(rst)

        if syn and not ack:
            s["client_syn"] += 1

            if handshake[original] == 0:
                handshake[original] = 1

        if (ack and not syn and not rst
                and handshake[original] == 2):
            handshake[original] = 3

    else:
        s["server_packets"] += 1
        s["server_payload"] += int(payload)
        s["server_fin"] += int(fin)
        s["server_rst"] += int(rst)

        if syn and ack:
            s["server_synack"] += 1

            if handshake[original] == 1:
                handshake[original] = 2

# 核对客户端包数与原数据库是否一致。
differences = []

for key, (first, last, expected) in candidates.items():
    actual = stats[key]["client_packets"]

    if actual != expected:
        differences.append((key, expected, actual))

if differences:
    print("差异示例：", differences[:5])
    raise SystemExit(f"共有 {len(differences)} 条流包数不一致")

print("69,247条候选流客户端包数逐条核对通过")

# 按时间段和目标设备统计。
groups = defaultdict(Counter)

for key, (first, last, expected) in candidates.items():
    src, sport, dst, dport = key
    role = "fit" if first < cut else "validation"

    group = groups[role, dst, dport]
    s = stats[key]

    span = last_seen[key] - first_seen[key]

    group["flows"] += 1
    group["client_syn"] += s["client_syn"] > 0
    group["multiple_syn"] += s["client_syn"] > 1
    group["server_synack"] += s["server_synack"] > 0
    group["handshake"] += handshake[key] == 3
    group["client_payload"] += s["client_payload"] > 0
    group["server_payload"] += s["server_payload"] > 0
    group["server_reply"] += s["server_packets"] > 0

    group["client_fin"] += s["client_fin"] > 0
    group["client_rst"] += s["client_rst"] > 0
    group["server_fin"] += s["server_fin"] > 0
    group["server_rst"] += s["server_rst"] > 0

    group["client_30s"] += last - first >= 30 * NS
    group["bidirectional_30s"] += span >= 30 * NS
    group["span_ns_total"] += span

    if last - first < 30 * NS and span >= 30 * NS:
        group["short_client_long_bidirectional"] += 1

    if (s["client_fin"] == 0 and s["client_rst"] == 0
            and s["server_fin"] == 0 and s["server_rst"] == 0):
        group["no_close_observed"] += 1

if len(groups) != 9:
    raise SystemExit(f"目标组数量异常：{len(groups)}")

if sum(s["flows"] for s in groups.values()) != 69247:
    raise SystemExit("分组总数不一致")

fields = [
    "flows", "client_syn", "multiple_syn",
    "server_synack", "handshake",
    "client_payload", "server_payload", "server_reply",
    "client_fin", "client_rst", "server_fin", "server_rst",
    "client_30s", "bidirectional_30s",
    "short_client_long_bidirectional",
    "no_close_observed"
]

output.parent.mkdir(parents=True, exist_ok=True)
temp = output.with_suffix(".csv.tmp")

with temp.open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow([
        "role", "dst_ip", "dst_port",
        *fields, "mean_bidirectional_span_s"
    ])

    for (role, dst, port), s in sorted(
            groups.items(),
            key=lambda item: (item[0][0], -item[1]["flows"])):

        n = s["flows"]
        mean_span = s["span_ns_total"] / n / NS

        print(f"\n{role} | {dst}:{port} | {n:,} 条")

        for field, title in [
            ("handshake", "握手顺序证据"),
            ("client_payload", "客户端有负载"),
            ("server_reply", "服务端有回复"),
            ("server_payload", "服务端有负载"),
            ("server_rst", "服务端RST"),
            ("server_fin", "服务端FIN"),
            ("client_rst", "客户端RST"),
            ("client_fin", "客户端FIN"),
            ("client_30s", "单向跨度≥30秒"),
            ("bidirectional_30s", "双向跨度≥30秒"),
            ("short_client_long_bidirectional", "单向短但双向长"),
            ("no_close_observed", "未观察到关闭标志"),
            ("multiple_syn", "多次初始SYN"),
        ]:
            print(f"  {title} {s[field]:,} ({s[field]/n:.2%})")

        print(f"  平均双向观测跨度 {mean_span:.3f} 秒")

        writer.writerow([
            role, dst, port,
            *[s[field] for field in fields],
            round(mean_span, 6)
        ])

temp.replace(output)

print(f"\n全部核对完成，已保存 {output}")
