import csv
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

import extract_scenario_flows_60s as extractor

# 输入是原来的切分表、原 PCAP 和审核后的整段流库。
# 输出放在独立目录，原训练脚本的数据路径仍指向整段结果。
original = Path("results/scenario_flow_features/all/reviewed_flows.sqlite").resolve()
output = Path("results/scenario_flow_features_60s/all")
output.mkdir(parents=True, exist_ok=True)
extractor.OUT = output.parent

with extractor.MANIFEST.open(newline="", encoding="utf-8-sig") as stream:
    manifest = list(csv.DictReader(stream))

# 用原时间段和完整五元组把窗口流关联到审核标签。
# 同一五元组在不同窗口可重复出现，但只关联一条原段标签。
key = ("split", "start_utc", "end_utc", "src_ip", "src_port",
       "dst_ip", "dst_port", "protocol")
key_sql = ", ".join(key)
match = " AND ".join(f"f.{name} = e.{name}" for name in key)

# 把窗口结果重新加回训练段和测试段，对照原库包数、字节数和标志计数。
fields = ("packet_count", "frame_bytes_total", "syn_count",
          "ack_count", "fin_count", "rst_count")
sums = ", ".join(f"SUM({field})" for field in fields)
report = []

with TemporaryDirectory(dir=output) as temp:
    work = Path(temp)
    database = work / "reviewed_flows.sqlite"
    counts = work / "sample_counts_reviewed.csv"

    with closing(sqlite3.connect(database)) as db:
        db.execute("PRAGMA temp_store = FILE")
        db.execute("ATTACH DATABASE ? AS original", (original.as_uri() + "?mode=ro",))

        for pcap in extractor.LABELS:
            rows = sorted(
                (row for row in manifest
                 if row["source_pcap"] == pcap and row["split"] in {"train", "test"}),
                key=lambda row: extractor.boundary(row["start_utc_inclusive"]),
            )
            if {row["split"] for row in rows} != {"train", "test"}:
                raise SystemExit(f"{pcap} 缺少训练段或测试段")

            # 原提取逻辑按抓包逐个保存结果。中断后可沿用已通过核对的场景库。
            stage = extractor.extract(pcap, rows, pilot=False).resolve()
            db.execute("ATTACH DATABASE ? AS windowed", (stage.as_uri() + "?mode=ro",))

            # 唯一索引确保关联时一条窗口流不会被复制成多条。
            db.execute(f"""
                CREATE TEMP TABLE eligible AS
                SELECT {key_sql}, evaluation_label
                FROM original.reviewed_flows WHERE source_pcap = ?
            """, (pcap,))
            db.execute(f"CREATE UNIQUE INDEX eligible_key ON eligible ({key_sql})")

            selected = f"""
                SELECT f.*, e.evaluation_label
                FROM windowed.flows AS f JOIN eligible AS e ON {match}
            """
            db.execute(f"CREATE TABLE IF NOT EXISTS reviewed_flows AS {selected} LIMIT 0")
            db.execute(f"INSERT INTO reviewed_flows {selected}")

            before = db.execute(f"""
                SELECT split, evaluation_label, {sums}
                FROM original.reviewed_flows WHERE source_pcap = ?
                GROUP BY split, evaluation_label
            """, (pcap,)).fetchall()
            after = db.execute(f"""
                SELECT split, evaluation_label, COUNT(*), {sums}
                FROM reviewed_flows WHERE source_pcap = ?
                GROUP BY split, evaluation_label
            """, (pcap,)).fetchall()

            # 分组和各项累计量都要一致，窗口流数独立记录。
            if len(before) != 2 or before != [(s, label, *totals)
                                               for s, label, _, *totals in after]:
                raise SystemExit(f"{pcap} 回卷计数核对失败：原库 {before}，新库 {after}")
            for split, label, samples, *totals in after:
                report.append((pcap, label, split, samples))
                print(f"{pcap} | {split} | {samples:,} 条窗口流 | "
                      f"{totals[0]:,} 帧 | 回卷核对通过", flush=True)

            db.execute("DROP TABLE eligible")
            db.commit()
            db.execute("DETACH DATABASE windowed")

    with counts.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["source_pcap", "scenario_label", "split", "included_flows"])
        writer.writerows(report)

    # 六类全部通过后才发布合并评估库及其计数表。
    database.replace(output / database.name)
    counts.replace(output / counts.name)

print(f"60秒评估库已生成：{output / database.name}")
