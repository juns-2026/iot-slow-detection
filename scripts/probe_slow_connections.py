import argparse
import csv
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from socket import inet_ntoa

import dpkt
from scapy.utils import RawPcapReader

# 时间统一使用纳秒。
NS = 1_000_000_000
STEP = 5 * NS
AGE = 30 * NS
RECENT = 10 * NS
IDLE = 60 * NS

DATA = Path("results/scenario_flow_features/all").resolve()
PCAP = "DDoS-SlowLoris.pcap"
OUT = Path("results/experiment3/slow_connection_probe.csv")


def read_db(name):
    path = DATA / name
    return closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True))


def packets(path, start, end):
    with closing(RawPcapReader(str(path))) as reader:
        if reader.linktype != 1:
            raise ValueError("预期以太网 PCAP")
        scale = 1 if reader.nano else 1000
        prior = start

        for raw, meta in reader:
            now = int(meta.sec) * NS + int(meta.usec) * scale
            if not start <= now < end:
                continue

            if now < prior:
                raise ValueError("训练段抓包时间乱序，请检查时间顺序")
            prior = now

            try:
                ip = dpkt.ethernet.Ethernet(raw).data
            except (dpkt.UnpackError, ValueError):
                continue

            if not isinstance(ip, dpkt.ip.IP) or ip.mf or ip.offset:
                continue

            tcp = ip.data
            if isinstance(tcp, dpkt.tcp.TCP):
                key = (
                    inet_ntoa(ip.src), tcp.sport,
                    inet_ntoa(ip.dst), tcp.dport
                )
                yield now, key, tcp.flags, bool(tcp.data)


def reverse(key):
    src, sport, dst, dport = key
    return dst, dport, src, sport


class Probe:
    def __init__(self, start, end, cohorts):
        self.start = start
        self.end = end
        self.tick = start
        self.cohorts = cohorts
        self.active = {}
        self.pending = defaultdict(list)
        self.seen = set()
        self.coverage = Counter()
        self.values = Counter()

    def advance(self, now):
        # 判定时刻之后的数据不能提前使用。
        while self.tick <= now and self.tick < self.end:
            low = Counter()

            for key, state in list(self.active.items()):
                born, last, handshake, older, _ = state

                if self.tick - last > IDLE:
                    del self.active[key]
                elif (handshake == 3
                      and self.tick - born >= AGE
                      and (older is None or older < self.tick - RECENT)):
                    low[key[0]] += 1

            for cohort, src in self.pending.pop(self.tick, ()):
                self.values[cohort, low[src]] += 1

            self.tick += STEP

    def add(self, now, key, flags, payload):
        self.advance(now)
        syn = bool(flags & dpkt.tcp.TH_SYN)
        ack = bool(flags & dpkt.tcp.TH_ACK)
        backwards = reverse(key)

        # 观察到连接关闭时，释放对应状态。
        if flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST):
            self.active.pop(key, None)
            self.active.pop(backwards, None)
            return

        # 记录新连接的起始时刻。
        if syn and not ack and key not in self.active and backwards not in self.active:
            self.active[key] = [now, now, 1, None, None]
            cohort = self.cohorts.get(key)

            if cohort and key not in self.seen:
                self.seen.add(key)
                offset = now + AGE - self.start
                deadline = self.start + (offset + STEP - 1) // STEP * STEP

                if deadline < self.end:
                    self.pending[deadline].append((cohort, key[0]))
                    self.coverage[cohort, "scheduled"] += 1
                else:
                    self.coverage[cohort, "too_near_end"] += 1

        if key in self.active:
            state = self.active[key]
            state[1] = now

            if ack and not syn and state[2] == 2:
                state[2] = 3

            if payload:
                state[3], state[4] = state[4], now

        elif backwards in self.active:
            state = self.active[backwards]
            state[1] = now

            if syn and ack and state[2] == 1:
                state[2] = 2


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--pcap", type=Path,
        default=Path("data/cic_iot_2023/raw/pcap") / PCAP
    )
    args = parser.parse_args()

    # 从审核后的数据库读取原训练段。
    with read_db("reviewed_flows.sqlite") as db:
        bounds = db.execute("""
            SELECT DISTINCT start_utc, end_utc,
                   strftime('%s', start_utc),
                   strftime('%s', end_utc)
            FROM reviewed_flows
            WHERE source_pcap = ? AND split = 'train'
        """, (PCAP,)).fetchall()

        if len(bounds) != 1:
            raise ValueError(f"预期一段训练流，实际 {bounds}")

        start_text, _, start_s, end_s = bounds[0]

        attack = set(db.execute("""
            SELECT src_ip, src_port, dst_ip, dst_port
            FROM reviewed_flows
            WHERE source_pcap = ? AND split = 'train'
              AND start_utc = ? AND protocol = 'TCP'
        """, (PCAP, start_text)))

    involved = {
        address for src, _, dst, _ in attack
        for address in (src, dst)
    }

    # 读取独立正常训练抓包中的通信记录。
    with read_db("BenignTraffic.sqlite") as db:
        services = set(db.execute("""
            SELECT DISTINCT src_ip, dst_ip, dst_port
            FROM flows
            WHERE split = 'train' AND protocol = 'TCP'
        """))

    with read_db("DDoS-SlowLoris.sqlite") as db:
        flows = db.execute("""
            SELECT src_ip, src_port, dst_ip, dst_port, first_ns
            FROM flows
            WHERE split = 'train' AND start_utc = ?
              AND protocol = 'TCP'
        """, (start_text,)).fetchall()

    start, end = int(start_s) * NS, int(end_s) * NS
    cut = start + (end - start) * 4 // 5

    # 按时间划分拟合段和验证段。
    cohorts = [{}, {}]

    for src, sport, dst, dport, first in flows:
        key = (src, sport, dst, dport)

        if key in attack:
            label = "slowloris_candidate"
        elif (src not in involved and dst not in involved
              and (src, dst, dport) in services):
            label = "background_with_normal_record"
        else:
            continue

        cohorts[int(first >= cut)][key] = label

    probes = [
        Probe(start, cut, cohorts[0]),
        Probe(cut, end, cohorts[1])
    ]

    print(f"审核攻击候选流 {len(attack):,}", flush=True)
    print("开始读取原始抓包", flush=True)

    # 所有符合条件的 TCP 包都参与状态更新。
    for number, (now, key, flags, payload) in enumerate(
            packets(args.pcap, start, end), 1):
        probes[int(now >= cut)].add(now, key, flags, payload)

        if number % 100_000 == 0:
            print(f"已处理 {number:,} 个训练时段 TCP 包", flush=True)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    temp = OUT.with_suffix(".csv.tmp")

    with temp.open("w", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow([
            "role", "cohort",
            "prior_observed_long_sparse_connections", "samples"
        ])

        for role, probe in zip(("fit", "validation"), probes):
            probe.advance(probe.end)

            for cohort, count in sorted(Counter(probe.cohorts.values()).items()):
                picked = probe.coverage[cohort, "scheduled"]
                near_end = probe.coverage[cohort, "too_near_end"]

                histogram = {
                    v: n for (g, v), n in probe.values.items()
                    if g == cohort
                }

                if sum(histogram.values()) != picked:
                    raise ValueError("评分数与已计划观测数不同")

                print(
                    f"{role} | {cohort} | 原流 {count:,}"
                    f" | 已观测 {picked:,}"
                    f" | 临近段尾 {near_end:,}"
                    f" | 缺起始SYN {count-picked-near_end:,}"
                    f" | 特征非零 {picked-histogram.get(0, 0):,}"
                )

                for value, n in sorted(histogram.items()):
                    writer.writerow([role, cohort, value, n])

    temp.replace(OUT)
    print(f"已保存 {OUT}")


if __name__ == "__main__":
    main()
