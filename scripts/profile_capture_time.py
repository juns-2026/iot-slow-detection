import csv
from contextlib import closing
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from scapy.utils import RawPcapReader

raw = Path("data/cic_iot_2023/raw/pcap")
report = Path("records/pcap_frames_by_5min.csv")
window = 300

names = [
    "BenignTraffic", "DDoS-SlowLoris", "DictionaryBruteForce",
    "Recon-PortScan", "DDoS-SYN_Flood", "DDoS-UDP_Flood",
]
rows = []

for name in names:
    path = raw / f"{name}.pcap"
    counts = Counter()
    print(f"正在读取 {path.name}", flush=True)

    with closing(RawPcapReader(str(path))) as reader:
        for _, meta in reader:
            start = (meta.sec // window) * window
            counts[start] += 1

    if not counts:
        raise SystemExit(f"{path.name} 没有读到帧")

    starts = range(min(counts), max(counts) + window, window)
    for start in starts:
        utc = datetime.fromtimestamp(start, tz=timezone.utc)
        rows.append((path.name, utc.isoformat(), counts[start]))

    print(f"  总帧数={sum(counts.values()):,}，覆盖窗口={len(starts)}，"
          f"有帧窗口={len(counts)}，空窗口={len(starts) - len(counts)}",
          flush=True)

with report.open("w", newline="", encoding="utf-8") as output:
    writer = csv.writer(output)
    writer.writerow(["source_pcap", "window_start_utc", "frame_count"])
    writer.writerows(rows)

print(f"时间分布表已写入 {report}")
