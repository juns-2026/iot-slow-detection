"""在项目根目录运行。--pilot 核对字典暴破测试段，--all 汇总六个场景。"""
import argparse
import csv
import hashlib
import json
import sqlite3
from bisect import bisect_right
from contextlib import closing
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from socket import inet_ntoa
from tempfile import TemporaryDirectory

import dpkt
from scapy.utils import RawPcapReader

MANIFEST = Path("records/pcap_time_split_draft.csv")
RAW = Path("data/cic_iot_2023/raw/pcap")
OUT = Path("results/scenario_flow_features")
LABELS = {  # 文件名和 Label 值都取自本项目已经核对的清单。
    "DictionaryBruteForce.pcap": "DICTIONARYBRUTEFORCE",
    "BenignTraffic.pcap": "BENIGN",
    "DDoS-SlowLoris.pcap": "DDOS-SLOWLORIS",
    "Recon-PortScan.pcap": "RECON-PORTSCAN",
    "DDoS-SYN_Flood.pcap": "DDOS-SYN_FLOOD",
    "DDoS-UDP_Flood.pcap": "DDOS-UDP_FLOOD",
}
BRUTE = "DictionaryBruteForce.pcap"
# 先把 IAT 保存成整数分子和分母。单包流的分母为 0，均值没有定义。
SCHEMA = """
CREATE TABLE segments(
    segment INTEGER PRIMARY KEY, source_pcap TEXT, scenario_label TEXT, split TEXT,
    start_utc TEXT, end_utc TEXT, expected_frames INTEGER, frames INTEGER DEFAULT 0,
    kept INTEGER DEFAULT 0
);
CREATE TABLE stats(
    segment INTEGER, src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
    protocol TEXT, first_ns INTEGER, last_ns INTEGER, packet_count INTEGER,
    frame_bytes_total INTEGER, min_frame_bytes INTEGER, max_frame_bytes INTEGER,
    syn_count INTEGER, ack_count INTEGER, fin_count INTEGER, rst_count INTEGER,
    window_id INTEGER NOT NULL,
    PRIMARY KEY(segment,src_ip,src_port,dst_ip,dst_port,protocol,window_id)
) WITHOUT ROWID;
CREATE VIEW flows AS
SELECT segments.source_pcap, segments.scenario_label, segments.split,
       segments.start_utc, segments.end_utc, stats.*,
       last_ns-first_ns AS duration_ns, packet_count-1 AS iat_gap_count
FROM stats JOIN segments USING(segment);
CREATE TABLE run_info(signature TEXT);
"""
# 首次见到五元组就建一行。再次见到同一组就累计，并更新两端时间和长度极值。
UPSERT = """
INSERT INTO stats VALUES (?,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?,?)
ON CONFLICT(segment,src_ip,src_port,dst_ip,dst_port,protocol,window_id) DO UPDATE SET
    first_ns=min(first_ns,excluded.first_ns), last_ns=max(last_ns,excluded.last_ns),
    packet_count=packet_count+1, frame_bytes_total=frame_bytes_total+excluded.frame_bytes_total,
    min_frame_bytes=min(min_frame_bytes,excluded.min_frame_bytes),
    max_frame_bytes=max(max_frame_bytes,excluded.max_frame_bytes),
    syn_count=syn_count+excluded.syn_count, ack_count=ack_count+excluded.ack_count,
    fin_count=fin_count+excluded.fin_count, rst_count=rst_count+excluded.rst_count
"""


def boundary(text):
    dt = datetime.fromisoformat(text)  # 本项目的切分边界是带时区的整秒。
    if dt.utcoffset() is None or dt.microsecond:
        raise ValueError(f"时间段边界必须带时区且对齐到整秒：{text}")
    return int(dt.timestamp())


def packet_fields(raw):
    # 数据集用以太网封装。读外层 IPv4，跳过分片，只保留直接承载的 TCP 或 UDP。
    try:
        ip = dpkt.ethernet.Ethernet(raw).data
    except (dpkt.UnpackError, ValueError):
        return
    if not isinstance(ip, dpkt.ip.IP) or ip.mf or ip.offset:
        return
    transport = ip.data
    if isinstance(transport, dpkt.tcp.TCP):
        protocol, flags = "TCP", transport.flags
    elif isinstance(transport, dpkt.udp.UDP):
        protocol, flags = "UDP", 0
    else:
        return
    # 源和目的按抓包方向保留。SYN+ACK 会分别给 SYN 和 ACK 各加一。
    key = (inet_ntoa(ip.src), transport.sport, inet_ntoa(ip.dst), transport.dport, protocol)
    return key, tuple(int(bool(flags & bit)) for bit in (2, 16, 1, 4))


def fill(db, path, rows):
    starts = [boundary(r["start_utc_inclusive"]) for r in rows]
    ends = [boundary(r["end_utc_exclusive"]) for r in rows]
    if any(a >= b for a, b in zip(starts, ends)) or any(a < b for a, b in zip(starts[1:], ends)):
        raise ValueError("切分表有逆序、空段或重叠时间段")
    for i, row in enumerate(rows):
        db.execute("INSERT INTO segments VALUES (?,?,?,?,?,?,?,0,0)",
                   (i, path.name, LABELS[path.name], row["split"], row["start_utc_inclusive"],
                    row["end_utc_exclusive"], int(row["frame_count"])))
    frames, kept = [0] * len(rows), [0] * len(rows)
    batch = []
    # closing 兼容虚拟机上不支持 with 的旧版 RawPcapReader。
    with closing(RawPcapReader(str(path))) as reader:
        if reader.linktype != 1:
            raise ValueError(f"当前脚本需要以太网 PCAP，实际链路类型 {reader.linktype}")
        scale = 1 if reader.nano else 1000  # 微秒文件乘 1000，统一成整数纳秒。
        for n, (raw, meta) in enumerate(reader, 1):
            if n % 1000000 == 0:
                print(f"  已扫描 {n:,} 帧", flush=True)
            i = bisect_right(starts, meta.sec) - 1  # 按每一帧自己的时间找所属段。
            if i < 0 or meta.sec >= ends[i]:
                continue
            frames[i] += 1
            fields = packet_fields(raw)
            if fields is None:
                continue
            key, flags = fields
            ns = meta.sec * 1000000000 + meta.usec * scale
            length = meta.wirelen  # 使用抓包记录的原始帧长度，与之前的口径一致。
            window_id = (meta.sec - starts[i]) // 60
            batch.append((i, *key, ns, ns, length, length, length, *flags, window_id))
            kept[i] += 1
            if len(batch) >= 20000:  # 分批写盘，内存不随捕获文件的总包数增长。
                db.executemany(UPSERT, batch)
                db.commit()
                batch.clear()
    db.executemany(UPSERT, batch)
    for i, row in enumerate(rows):
        if frames[i] != int(row["frame_count"]):
            raise ValueError(f"{path.name} 第 {i+1} 段实读 {frames[i]}，切分表 {row['frame_count']}")
        sums = db.execute("SELECT coalesce(sum(packet_count),0) FROM stats WHERE segment=?", (i,))
        if sums.fetchone()[0] != kept[i]:
            raise ValueError("流表累计包数与纳入帧数不符")
        db.execute("UPDATE segments SET frames=?,kept=? WHERE segment=?", (frames[i], kept[i], i))
    db.commit()


def audit(db):
    # 用旧脚本输出的每一行独立核对五元组、包数、总字节数和首末时间。
    p = Path("results/bruteforce_test_audit/flows_unreviewed.csv")
    summary = db.execute("SELECT sum(frames),sum(kept),(SELECT count(*) FROM stats) FROM segments").fetchone()
    if summary != (10405, 9854, 1703):
        raise ValueError(f"字典暴破测试段数量不符：{summary}")
    seen = set()
    with p.open(encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            key = (row["src_ip"], int(row["src_port"]), row["dst_ip"], int(row["dst_port"]), row["protocol"])
            actual = db.execute("""SELECT packet_count,frame_bytes_total,first_ns,last_ns FROM stats
                WHERE segment=0 AND src_ip=? AND src_port=? AND dst_ip=? AND dst_port=? AND protocol=?""", key).fetchone()
            expected = (int(row["packet_count"]), int(row["frame_bytes_total"]),
                        int(Decimal(row["first_time_epoch"]) * 10**9),
                        int(Decimal(row["last_time_epoch"]) * 10**9))
            if actual != expected or key in seen:
                raise ValueError(f"五元组重复或两套结果有差异：{key}，旧 {expected}，新 {actual}")
            seen.add(key)
    if len(seen) != summary[2]:
        raise ValueError("旧流表缺少记录")
    print("逐流核对通过 | 10,405 帧 | 纳入 9,854 帧 | 跳过 551 帧 | 1,703 条单向流")


def extract(name, rows, pilot):
    path = RAW / name
    out = OUT / ("pilot" if pilot else "all")
    out.mkdir(parents=True, exist_ok=True)
    final = out / (path.stem + ".sqlite")
    # 完整运行可从已完成的场景继续。输入路径、大小、修改时间、切分或脚本变动则要求复核。
    st = path.stat()
    signature = hashlib.sha256(Path(__file__).read_bytes() + json.dumps(
        [str(path.resolve()), st.st_size, st.st_mtime_ns, rows], sort_keys=True
    ).encode()).hexdigest()
    if final.exists():
        with closing(sqlite3.connect(str(final))) as db:
            if db.execute("SELECT signature FROM run_info").fetchone() != (signature,):
                raise ValueError(f"{final} 对应另一版输入或脚本，请先另存原结果")
            if pilot:
                audit(db)
        print(f"沿用已核对的结果 {final}")
        return final
    print(f"读取 {name}", flush=True)
    with TemporaryDirectory(dir=out) as tmp:
        tmp_db = Path(tmp) / "flows.sqlite"
        with closing(sqlite3.connect(str(tmp_db))) as db:
            db.executescript(SCHEMA)
            fill(db, path, rows)
            if pilot:
                audit(db)
            db.execute("INSERT INTO run_info VALUES (?)", (signature,))
            db.commit()
        tmp_db.replace(final)  # 只有整份文件通过检查，才发布数据库。
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--pilot", action="store_true")
    modes.add_argument("--all", action="store_true")
    args = parser.parse_args()
    with MANIFEST.open(encoding="utf-8-sig", newline="") as f:
        manifest = list(csv.DictReader(f))
    names = [BRUTE] if args.pilot else list(LABELS)
    if not args.pilot and {r["source_pcap"] for r in manifest} != set(names):
        raise ValueError("切分表场景与已核对的六类清单不一致")
    summary = []
    for name in names:
        rows = [r for r in manifest if r["source_pcap"] == name and r["split"] != "gap"]
        if args.pilot:
            rows = [r for r in rows if r["split"] == "test"]
        wanted = {"test"} if args.pilot else {"train", "test"}
        if {r["split"] for r in rows} != wanted:
            raise ValueError(f"{name} 的训练或测试段与预期不符")
        final = extract(name, rows, args.pilot)
        with closing(sqlite3.connect(str(final))) as db:
            # 先按段数流，再按 train/test 汇总。段间相同五元组算不同样本。
            summary.extend(db.execute("""
                WITH counts AS (SELECT segment,count(*) AS n FROM stats GROUP BY segment)
                SELECT source_pcap,scenario_label,split,sum(frames),sum(kept),sum(frames-kept),
                       sum(coalesce(n,0)) FROM segments LEFT JOIN counts USING(segment)
                GROUP BY source_pcap,scenario_label,split ORDER BY split DESC
            """))
    report = final.parent / "sample_counts.csv"
    with TemporaryDirectory(dir=report.parent) as tmp:
        stage = Path(tmp) / report.name
        with stage.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["source_pcap","scenario_label","split","frames","kept_frames",
                             "skipped_frames","directional_flow_samples"])
            writer.writerows(summary)
        stage.replace(report)
    print(f"样本数统计表：{report}")


if __name__ == "__main__":
    main()
