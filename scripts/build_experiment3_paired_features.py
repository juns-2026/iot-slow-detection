import csv
from collections import Counter
from contextlib import closing
from datetime import datetime
from pathlib import Path
from socket import inet_ntoa

import dpkt
from scapy.utils import RawPcapReader

# 复用上一轮已经验证过的状态计算逻辑。
from probe_slow_connections import Probe, read_db, NS, AGE, STEP

RAW = Path("data/cic_iot_2023/raw/pcap")
OUT = Path("results/experiment3/paired")
OUT.mkdir(parents=True, exist_ok=True)

expected = {
    "BenignTraffic.pcap": {
        "fit": (29337, 1906),
        "validation": (6440, 524),
    },
    "DDoS-SlowLoris.pcap": {
        "fit": (59329, 13441),
        "validation": (9916, 9846),
    },
}


def load_cohorts(pcap):
    # 只读取原训练集，正式测试集暂不参与。
    if pcap == "BenignTraffic.pcap":
        database = "BenignTraffic.sqlite"
        table = "flows"
        condition = "split = 'train' AND protocol = 'TCP'"
        params = ()
    else:
        database = "reviewed_flows.sqlite"
        table = "reviewed_flows"
        condition = (
            "split = 'train' AND protocol = 'TCP' "
            "AND source_pcap = ?"
        )
        params = (pcap,)

    with read_db(database) as db:
        bounds = db.execute(
            f"SELECT DISTINCT start_utc, end_utc "
            f"FROM {table} WHERE {condition}",
            params
        ).fetchall()

        if len(bounds) != 1:
            raise ValueError(f"时间段数量异常：{bounds}")

        rows = db.execute(
            f"SELECT src_ip, src_port, dst_ip, dst_port, first_ns "
            f"FROM {table} WHERE {condition}",
            params
        ).fetchall()

    start_text, end_text = bounds[0]

    start = int(datetime.fromisoformat(start_text).timestamp()) * NS
    end = int(datetime.fromisoformat(end_text).timestamp()) * NS
    cut = start + (end - start) * 4 // 5

    cohorts = [{}, {}]

    for src, sport, dst, dport, first in rows:
        key = (src, sport, dst, dport)
        group = int(first >= cut)

        if key in cohorts[group]:
            raise ValueError("五元组重复")

        # 用五元组作为统计记录标识，便于逐流关联。
        cohorts[group][key] = key

    if set(cohorts[0]) & set(cohorts[1]):
        raise ValueError("两个内部时间段出现重复样本")

    return start, cut, end, cohorts


class Prefix:
    def __init__(self, now, deadline):
        self.first = now
        self.last = now
        self.deadline = deadline
        self.count = 0
        self.total = 0
        self.minimum = None
        self.maximum = 0
        self.flags = [0, 0, 0, 0]

    def add(self, now, length, flags):
        # 只使用判定时刻之前已经到达的数据。
        if now >= self.deadline:
            return

        self.last = now
        self.count += 1
        self.total += length

        if self.minimum is None:
            self.minimum = length
        else:
            self.minimum = min(self.minimum, length)

        self.maximum = max(self.maximum, length)

        # SYN、ACK、FIN、RST，保持实验二的计数方式。
        for i, bit in enumerate((2, 16, 1, 4)):
            self.flags[i] += int(bool(flags & bit))

    def features(self):
        duration = self.last - self.first

        if self.count == 1:
            iat = -1.0
        else:
            iat = duration / (1000.0 * (self.count - 1))

        return [
            self.count, self.total,
            self.minimum, self.maximum,
            duration, iat,
            *self.flags, 6
        ]


def process(pcap):
    start, cut, end, cohorts = load_cohorts(pcap)

    probes = [
        Probe(start, cut, cohorts[0]),
        Probe(cut, end, cohorts[1])
    ]

    prefixes = [{}, {}]
    previous = start

    print(f"\n开始读取 {pcap}", flush=True)
    print(f"拟合段原流数 {len(cohorts[0]):,}")
    print(f"验证段原流数 {len(cohorts[1]):,}")

    with closing(RawPcapReader(str(RAW / pcap))) as reader:
        if reader.linktype != 1:
            raise ValueError("抓包链路类型异常")

        scale = 1 if reader.nano else 1000

        for number, (raw, meta) in enumerate(reader, 1):

            if number % 200000 == 0:
                print(f"已扫描 {number:,} 帧", flush=True)

            now = int(meta.sec) * NS + int(meta.usec) * scale

            if not start <= now < end:
                continue

            if now < previous:
                raise ValueError("抓包时间顺序异常")

            previous = now

            try:
                ip = dpkt.ethernet.Ethernet(raw).data
            except (dpkt.UnpackError, ValueError):
                continue

            if not isinstance(ip, dpkt.ip.IP):
                continue

            if ip.mf or ip.offset:
                continue

            tcp = ip.data

            if not isinstance(tcp, dpkt.tcp.TCP):
                continue

            key = (
                inet_ntoa(ip.src), tcp.sport,
                inet_ntoa(ip.dst), tcp.dport
            )

            group = int(now >= cut)
            probe = probes[group]

            seen_before = key in probe.seen

            # 所有TCP通信都更新状态。
            probe.add(now, key, tcp.flags, bool(tcp.data))

            # 首次安排观测时，同时建立单流特征记录。
            if not seen_before and key in probe.seen:
                offset = now + AGE - probe.start
                deadline = (
                    probe.start + (offset + STEP - 1) // STEP * STEP
                )

                if deadline < probe.end:
                    prefixes[group][key] = Prefix(now, deadline)

            prefix = prefixes[group].get(key)

            if prefix is not None:
                prefix.add(now, meta.wirelen, tcp.flags)

    label = int(pcap == "DDoS-SlowLoris.pcap")
    target = OUT / f"{Path(pcap).stem}_paired.csv"
    temp = target.with_suffix(".csv.tmp")

    with temp.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, lineterminator="\n")

        writer.writerow([
            "role", "label",
            "src_ip", "src_port", "dst_ip", "dst_port",
            "first_ns", "decision_ns",
            "packet_count", "frame_bytes_total",
            "min_frame_bytes", "max_frame_bytes",
            "duration_ns", "iat_mean_us",
            "syn_count", "ack_count", "fin_count",
            "rst_count", "protocol_id",
            "source_long_sparse_count"
        ])

        for index, role in enumerate(("fit", "validation")):
            probe = probes[index]
            probe.advance(probe.end)

            paired = {}

            for (key, value), count in probe.values.items():
                if count != 1 or key in paired:
                    raise ValueError("同一样本出现重复观测")

                paired[key] = value

            if set(paired) != set(prefixes[index]):
                raise ValueError("单流特征和按源特征无法逐条对应")

            observed = len(paired)
            nonzero = sum(value > 0 for value in paired.values())

            if (observed, nonzero) != expected[pcap][role]:
                raise ValueError(
                    f"{pcap} {role} 与上次结果不一致："
                    f"{observed}, {nonzero}"
                )

            for key, value in paired.items():
                prefix = prefixes[index][key]

                if prefix.count <= 0:
                    raise ValueError("存在空单流记录")

                if prefix.last >= prefix.deadline:
                    raise ValueError("存在未来数据泄露")

                writer.writerow([
                    role, label, *key,
                    prefix.first, prefix.deadline,
                    *prefix.features(), value
                ])

            print(
                f"{role} | 逐流关联 {observed:,} 条"
                f" | 按源特征非零 {nonzero:,} 条"
                f" | 与上一轮计数一致",
                flush=True
            )

    temp.replace(target)
    print(f"已保存 {target}", flush=True)


if __name__ == "__main__":
    for filename in expected:
        process(filename)

    print("\n全部联合特征生成并核对完成")
