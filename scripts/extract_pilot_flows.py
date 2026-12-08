import csv
import sys
from collections import defaultdict
from decimal import Decimal
from pathlib import Path

from scapy.layers.inet import IP, TCP, UDP
from scapy.utils import PcapReader

pcap_path, csv_path = map(Path, sys.argv[1:])
flows = defaultdict(list)
total_frames = 0

with PcapReader(str(pcap_path)) as reader:
    for packet in reader:
        total_frames += 1
        if IP not in packet:
            continue

        ip = packet[IP]
        transport = ip.payload
        if ip.frag or ip.flags.MF or not isinstance(transport, (TCP, UDP)):
            continue

        protocol = "TCP" if isinstance(transport, TCP) else "UDP"
        key = (ip.src, transport.sport, ip.dst, transport.dport, protocol)
        flows[key].append((Decimal(str(packet.time)), packet.wirelen))

with csv_path.open("w", newline="", encoding="utf-8") as output:
    writer = csv.writer(output)
    writer.writerow([
        "source_pcap", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
        "first_time_epoch", "last_time_epoch", "duration_us",
        "packet_count", "frame_bytes_total", "iat_mean_us",
    ])

    for key, packets in flows.items():
        packets.sort(key=lambda item: item[0])
        first_time = packets[0][0]
        last_time = packets[-1][0]
        duration_us = (last_time - first_time) * 1_000_000
        packet_count = len(packets)
        total_bytes = sum(length for _, length in packets)
        mean_iat_us = duration_us / (packet_count - 1) if packet_count > 1 else ""

        writer.writerow([
            pcap_path.name, *key, first_time, last_time, duration_us,
            packet_count, total_bytes, mean_iat_us,
        ])

kept_frames = sum(len(packets) for packets in flows.values())
print(f"{pcap_path.name} | 读取 {total_frames} 帧 | 纳入 {kept_frames} 帧 "
      f"| 跳过 {total_frames - kept_frames} 帧 | 输出 {len(flows)} 条单向流")
