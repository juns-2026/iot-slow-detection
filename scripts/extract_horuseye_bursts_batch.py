import argparse
import ast
import csv
import io
import sqlite3
from bisect import bisect_right
from collections import Counter
from contextlib import ExitStack, closing
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from scapy.utils import RawPcapReader

PILOT = Path("results/horuseye/pilot")
OUT = Path("results/horuseye/batch")
RAW = Path("data/cic_iot_2023/raw/pcap")
PLAN = Path("records/horuseye_evaluation_plan.csv")
UPSTREAM = Path("/home/p4/experiments/HorusEye-v1.0.1/pcap_process/pcap2csv_attack.py")
DB = Path("results/scenario_flow_features/all/reviewed_flows.sqlite").resolve()
COLUMNS = ["time", "srcIP", "srcPort", "dstIP", "dstPort", "protocol",
           "ip_ihl", "ip_tos", "ip_flags", "ip_ttl", "tcp_dataofs", "tcp_flag",
           "tcp_window", "udp_len", "length", "srcMAC", "dstMAC"]


def load_renderer():
    # 只加载官方包转换函数及其依赖。跳过文件底部的批处理入口。
    tree = ast.parse(UPSTREAM.read_text(encoding="utf-8"), filename=str(UPSTREAM))
    selected = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef)):
            selected.append(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            try:
                ast.literal_eval(node.value)
            except (ValueError, TypeError):
                continue
            selected.append(node)
    tree.body = selected
    namespace = {"__name__": "horuseye_upstream", "__file__": str(UPSTREAM)}
    exec(compile(tree, str(UPSTREAM), "exec"), namespace)
    return namespace["render_csv_row"]


def load_reviewed(row):
    # 只有攻击测试段需要回查候选方向。正常段单独计分。
    if row["source_pcap"] == "BenignTraffic.pcap":
        return set()
    with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as db:
        candidates = {
            (src, sport, dst, dport, {"TCP": 6, "UDP": 17}[proto])
            for src, sport, dst, dport, proto in db.execute("""
                SELECT src_ip, src_port, dst_ip, dst_port, protocol
                FROM reviewed_flows
                WHERE source_pcap = ? AND split = 'test'
                  AND start_utc = ? AND end_utc = ?
            """, (row["source_pcap"], row["start_utc"], row["end_utc"]))
        }
    if len(candidates) != int(row["reviewed_directional_flows"]):
        raise ValueError(f"审核五元组计数不符：{row}")
    return candidates


def aggregate(packet_rows, emit, candidates=None, benign=False):
    # 状态按双向连接维护。输出仍保留首包的方向。
    active = {}
    counts = Counter()
    candidates = set() if candidates is None else candidates
    reverse = {(d, dp, s, sp, p) for s, sp, d, dp, p in candidates}

    def finish(state):
        _, direction, packets, size, hits, others = state
        label = ("benign" if benign else
                 "candidate" if hits and not others else "unassigned")
        emit(direction, packets, size, label)
        counts["bursts"] += 1
        counts["burst_packets"] += packets
        counts[label] += 1

    for row in packet_rows:
        t, src, sport, dst, dport, protocol, length = row
        direction = (src, sport, dst, dport, protocol)
        key = (protocol, tuple(sorted(((src, sport), (dst, dport)))))
        counts["eligible"] += 1
        state = active.get(key)
        if state is not None and (t - state[0] > 1 or state[2] > 14):
            finish(active.pop(key))
            counts["boundary_skips"] += 1
            continue
        if state is None:
            state = [t, direction, 0, 0, 0, 0]
            active[key] = state
        state[0] = t
        state[2] += 1
        state[3] += length
        state[4] += direction in candidates
        state[5] += direction not in candidates and direction not in reverse

    for state in active.values():
        finish(state)
    if counts["eligible"] != counts["burst_packets"] + counts["boundary_skips"]:
        raise ValueError("突发包数不闭合")
    return counts


def pilot_check():
    # 用已经由官方函数生成的包级 CSV 和突发表做逐行对照。
    for name in ("benign_train_10s", "benign_test_10s", "slowloris_test_10s"):
        by_protocol = {6: [], 17: []}
        with (PILOT / f"{name}_packets.psv").open(newline="") as stream:
            for row in csv.DictReader(stream, fieldnames=COLUMNS, delimiter="|"):
                parsed = parse(row)
                if parsed is not None:
                    by_protocol[parsed[5]].append(parsed)

        actual = []
        counts = aggregate(
            (*by_protocol[6], *by_protocol[17]),
            lambda direction, packets, size, _: actual.append((direction, packets, size)),
        )
        with (PILOT / f"{name}_bursts.csv").open(newline="") as stream:
            expected = [
                (tuple(ast.literal_eval(row["5-tuple"])),
                 int(row["pk_num"]), int(row["sum_len"]))
                for row in csv.DictReader(stream)
            ]
        if actual != expected:
            raise ValueError(f"{name} 与官方输出不一致：新 {len(actual)}，官方 {len(expected)}")
        print(f"{name} | {len(actual):,} 个突发逐条通过 | "
              f"{counts['boundary_skips']:,} 个边界跳过包", flush=True)


def parse(row):
    # 对应官方 TCP/UDP 过滤及 dropna。包长度采用官方转换输出的 length。
    if row["protocol"] not in {"6", "17"} or any(
        row[name] in (None, "", "nan", "NaN", "NA", "None") for name in COLUMNS
    ):
        return None
    return (float(row["time"]), row["srcIP"], int(row["srcPort"]),
            row["dstIP"], int(row["dstPort"]), int(row["protocol"]), int(row["length"]))


def read_spool(path):
    with path.open(newline="") as stream:
        for t, src, sport, dst, dport, proto, length in csv.reader(stream):
            yield float(t), src, int(sport), dst, int(dport), int(proto), int(length)


def process_capture(pcap, segments, renderer):
    # 一份 PCAP 只扫描一遍。分协议暂存，保留官方先 TCP 后 UDP 的处理顺序。
    starts = [int(datetime.fromisoformat(row["start_utc"]).timestamp()) for _, row in segments]
    ends = [int(datetime.fromisoformat(row["end_utc"]).timestamp()) for _, row in segments]
    frame_counts = Counter()
    with TemporaryDirectory(dir=OUT) as directory:
        work = Path(directory)
        paths = {(i, p): work / f"{i}_{p}.csv"
                 for i in range(len(segments)) for p in (6, 17)}
        buffer = io.StringIO()
        with ExitStack() as stack:
            writers = {
                key: csv.writer(stack.enter_context(path.open("w", newline="")))
                for key, path in paths.items()
            }
            reader = stack.enter_context(closing(RawPcapReader(str(RAW / pcap))))
            if reader.linktype != 1:
                raise ValueError(f"{pcap} 不是以太网抓包，请核对输入")
            for number, (payload, metadata) in enumerate(reader, 1):
                if number % 1_000_000 == 0:
                    print(f"{pcap} | 已扫描 {number:,} 帧", flush=True)
                i = bisect_right(starts, metadata.sec) - 1
                if i < 0 or metadata.sec >= ends[i]:
                    continue
                frame_counts[i] += 1
                buffer.seek(0)
                buffer.truncate(0)
                if renderer(metadata, payload, buffer):
                    fields = next(csv.reader(io.StringIO(buffer.getvalue()), delimiter="|"))
                    if len(fields) != len(COLUMNS):
                        raise ValueError(f"{pcap} 帧 {number} 的官方输出字段数异常")
                    parsed = parse(dict(zip(COLUMNS, fields)))
                    if parsed is not None:
                        writers[i, parsed[5]].writerow(parsed)

        for i, (number, row) in enumerate(segments):
            if frame_counts[i] != int(row["raw_frames"]):
                raise ValueError(f"{pcap} 第 {number} 段原始帧数与清单不符")
            candidate_keys = load_reviewed(row)
            staged = work / f"segment_{number:02d}.csv"
            with staged.open("w", newline="") as stream:
                writer = csv.writer(stream, lineterminator="\n")
                writer.writerow(["protocol", "pk_num", "sum_len", "label"])
                def emit(direction, packets, size, label):
                    writer.writerow([direction[-1], packets, size, label])
                def packets():
                    yield from read_spool(paths[i, 6])
                    yield from read_spool(paths[i, 17])
                counts = aggregate(packets(), emit, candidate_keys, pcap == "BenignTraffic.pcap")
            staged.replace(OUT / staged.name)
            print(f"第 {number} 段 | {pcap} | {row['role']} | 原始 {frame_counts[i]:,} 帧"
                  f" | 突发 {counts['bursts']:,} | 候选 {counts['candidate']:,}"
                  f" | 未归属 {counts['unassigned']:,}"
                  f" | 边界跳过 {counts['boundary_skips']:,} 包", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()

    # 全量模式也先过小样本对照，防止代码或输入口径发生变化。
    pilot_check()
    if not args.all:
        return

    OUT.mkdir(parents=True, exist_ok=True)
    with PLAN.open(newline="") as stream:
        plan = list(csv.DictReader(stream))
    renderer = load_renderer()
    for pcap in dict.fromkeys(row["source_pcap"] for row in plan):
        segments = [(i, row) for i, row in enumerate(plan, 1) if row["source_pcap"] == pcap]
        segments.sort(key=lambda item: datetime.fromisoformat(item[1]["start_utc"]))
        process_capture(pcap, segments, renderer)
    print(f"全部分段突发表已生成：{OUT}")


if __name__ == "__main__":
    main()
