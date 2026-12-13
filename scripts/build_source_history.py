import csv
import sqlite3
from collections import Counter, deque
from contextlib import closing
from itertools import groupby
from pathlib import Path
from tempfile import TemporaryDirectory

DATA = Path("results/scenario_flow_features/all").resolve()
OUT = Path("results/experiment3")
NS = 1_000_000_000
KEY = "source_pcap, split, start_utc, src_ip, src_port, dst_ip, dst_port, protocol"
SELECT = f"SELECT {KEY}, first_ns FROM flows ORDER BY split, start_utc, src_ip, first_ns"


def source_history(rows):
    short = deque()
    long = deque()
    ports = Counter()

    # 历史窗口包含左边界，不包含当前时刻。
    for now, same_time in groupby(rows, key=lambda row: row[-1]):
        while short and short[0] < now - 10 * NS:
            short.popleft()
        while long and long[0][0] < now - 60 * NS:
            _, port = long.popleft()
            ports[port] -= 1
            if ports[port] == 0:
                del ports[port]

        current = list(same_time)
        for row in current:
            dst_port = row[6]
            yield (*row[:-1], len(short), len(long), len(ports), ports[dst_port])

        # 同一个时间戳上的流不会互相计入对方的历史。
        for row in current:
            short.append(now)
            long.append((now, row[6]))
            ports[row[6]] += 1


def main():
    with (DATA / "sample_counts.csv").open(newline="", encoding="utf-8-sig") as stream:
        expected = {
            (row["source_pcap"], row["split"]): int(row["directional_flow_samples"])
            for row in csv.DictReader(stream)
        }
    if len(expected) != 12:
        raise SystemExit("原样本表预期为六份抓包 × train/test")

    OUT.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=OUT) as work:
        staged = Path(work) / "source_history.sqlite"
        with closing(sqlite3.connect(staged)) as dest:
            dest.execute(f"""
                CREATE TABLE source_history (
                    source_pcap TEXT, split TEXT, start_utc TEXT, src_ip TEXT,
                    src_port INTEGER, dst_ip TEXT, dst_port INTEGER, protocol TEXT,
                    prior_flows_10s INTEGER, prior_flows_60s INTEGER,
                    prior_dst_ports_60s INTEGER, prior_same_dst_port_60s INTEGER,
                    PRIMARY KEY ({KEY})
                ) WITHOUT ROWID
            """)
            insert = "INSERT INTO source_history VALUES (?,?,?,?,?,?,?,?,?,?,?,?)"
            counts = Counter()

            for pcap in sorted({pcap for pcap, _ in expected}):
                print(f"正在计算 {pcap}", flush=True)
                original = DATA / Path(pcap).with_suffix(".sqlite")
                with closing(sqlite3.connect(original.as_uri() + "?mode=ro", uri=True)) as db:
                    db.execute("PRAGMA temp_store = FILE")
                    rows = db.execute(SELECT)
                    buffer = []
                    # 每个原时间段、每个源 IP 单独维护历史。
                    for _, group in groupby(rows, key=lambda row: row[1:4]):
                        for record in source_history(group):
                            buffer.append(record)
                            counts[record[0], record[1]] += 1
                            if len(buffer) == 20_000:
                                dest.executemany(insert, buffer)
                                buffer.clear()
                    dest.executemany(insert, buffer)
                dest.commit()

                for split in ("train", "test"):
                    key = pcap, split
                    if counts[key] != expected[key]:
                        raise SystemExit(f"{key} 原流数与特征库不一致")
                    print(f"{pcap} | {split} | {counts[key]:,} 条核对通过", flush=True)

        final = OUT / staged.name
        staged.replace(final)
    print(f"已保存 {final}")


if __name__ == "__main__":
    main()
