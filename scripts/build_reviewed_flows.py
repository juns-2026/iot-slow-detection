import csv
import os
import sqlite3
import tempfile
from collections import Counter
from contextlib import closing
from pathlib import Path

# 根据脚本所在位置找到项目目录；从其他目录启动脚本也能找到数据。
ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "results/scenario_flow_features/all"
RECORDS = ROOT / "records"

# 读取一份带表头的 CSV，每行变为一个可以按字段名读取的字典。
def read_csv(path):
    with path.open(newline="", encoding="utf-8-sig") as source:
        return list(csv.DictReader(source))

# 条件不成立就停止，错误信息会写入运行日志。
def check(condition, message):
    if not condition:
        raise ValueError(message)

# 读入已审核的 12 行目标计数，以“抓包文件、训练或测试”为键。
counts = read_csv(DATA / "sample_counts_reviewed.csv")
expected = {(r["source_pcap"], r["split"]): r for r in counts}
files = sorted({r["source_pcap"] for r in counts})
check(len(counts) == 12 and len(files) == 6, "计数表应包含六份抓包、十二行")
check(set(expected) == {(f, s) for f in files for s in ("train", "test")},
      "计数表的训练或测试组合不完整")

# 将四种格式的规则统一成查找表；每条规则单独保留预期命中数。
lookup = {}
quotas = {}
owned = set()
for kind in ("bruteforce", "slowloris", "portscan", "flood"):
    for number, r in enumerate(read_csv(RECORDS / f"{kind}_label_rules.csv"), 1):
        decision = r.get("decision", "include_candidate")
        if decision == "exclude":
            continue
        check(decision == "include_candidate", f"未知规则决定：{decision}")

        rule = (kind, number)
        scan = kind == "portscan"
        quotas[rule] = int(r["flows"] if scan else r["expected_flows"])
        sources = [r["src_ip"]] if scan else r["allowed_src_ips"].split("|")

        # 端口扫描按整个目标组匹配；其他规则仅在写明 ANY 时放开目的端口。
        port = None if scan or r["dst_port"] == "ANY" else int(r["dst_port"])
        checked_ip = r.get("ownership_check_src_ip", "")

        # 对存在 IP 归属冲突的规则，记录获准设备的完整单向五元组。
        if checked_ip:
            check(checked_ip in sources, f"归属检查地址未列入规则：{rule}")
            for item in read_csv(ROOT / r["ownership_csv"]):
                if item["src_ip"] == checked_ip and item["ownership"] == r["required_ownership"]:
                    owned.add((rule, item["protocol"], checked_ip, int(item["src_port"]),
                               item["dst_ip"], int(item["dst_port"])))

        # 将一条包含多个源地址的规则展开，逐流查询时即可准确匹配。
        for ip in sources:
            key = (r["source_pcap"], r["split"], r["start_utc"], ip,
                   r["protocol"], r["dst_ip"], port)
            check(key not in lookup, f"重复规则：{key}")
            lookup[key] = (rule, ip == checked_ip)

# 先写独立临时库；只有下方所有核对都通过后才发布正式结果。
final = DATA / "reviewed_flows.sqlite"
seen = Counter()
hits = Counter()
schema = None
with tempfile.TemporaryDirectory(dir=DATA) as work:
    staged = Path(work) / final.name
    with closing(sqlite3.connect(staged)) as out:
        for pcap in files:
            print(f"正在筛选 {pcap}", flush=True)
            path = DATA / Path(pcap).with_suffix(".sqlite")

            # mode=ro 表示源数据库只读；模型需要的原特征从 flows 表原样复制。
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as src:
                cursor = src.execute("SELECT * FROM flows")
                columns = [c[0] for c in cursor.description]

                # 从第一份库取得字段名和类型，额外增加 evaluation_label。
                if schema is None:
                    schema = columns
                    fields = []
                    for _, name, typ, *_ in src.execute("PRAGMA table_info(flows)"):
                        quoted = '"' + name.replace('"', '""') + '"'
                        fields.append(f"{quoted} {typ}")
                    out.execute("CREATE TABLE reviewed_flows (" + ", ".join(fields)
                                + ", evaluation_label TEXT NOT NULL)")
                check(columns == schema, f"{pcap} 的流表字段或顺序不同")

                # 这些字段只用于筛选、区分方向和查验归属。
                names = ("source_pcap", "scenario_label", "split", "start_utc",
                         "src_ip", "protocol", "dst_ip", "dst_port", "src_port")
                indices = [columns.index(name) for name in names]
                marks = ",".join("?" for _ in range(len(columns) + 1))

                # 每批读 8192 行，避免把数百万条流一次装进内存。
                while True:
                    batch = cursor.fetchmany(8192)
                    if not batch:
                        break
                    kept = []
                    for record in batch:
                        file, label, split, start, ip, proto, dst, dp, sp = (
                            record[i] for i in indices
                        )
                        group = (pcap, split)
                        check(file == pcap and group in expected
                              and label == expected[group]["scenario_label"],
                              f"原库文件、划分或场景标签不一致：{group}")
                        seen[group] += 1

                        # 正常抓包的流直接保留；攻击场景只保留审核规则命中的流。
                        if pcap != "BenignTraffic.pcap":
                            base = (pcap, split, start, ip, proto, dst)
                            exact = lookup.get(base + (int(dp),))
                            any_port = lookup.get(base + (None,))
                            if exact is None and any_port is None:
                                continue
                            check(not (exact and any_port), f"固定端口和 ANY 规则重叠：{base}")
                            rule, check_owner = exact or any_port
                            if check_owner and (rule, proto, ip, int(sp), dst, int(dp)) not in owned:
                                continue
                            hits[rule] += 1

                        # 标签文字沿用场景类别；进入评估的资格由上面的筛选决定。
                        kept.append((*record, label))

                    out.executemany(f"INSERT INTO reviewed_flows VALUES ({marks})", kept)
            out.commit()

        # 第一层核对：检查每条纳入规则实际选中了多少流。
        for rule, quota in quotas.items():
            check(hits[rule] == quota, f"规则 {rule}：实选 {hits[rule]}，预期 {quota}")

        # 第二层核对：直接从新库重新计数，与审核表的 12 行逐项比较。
        actual = {(p, s): n for p, s, n in out.execute(
            "SELECT source_pcap, split, COUNT(*) FROM reviewed_flows GROUP BY source_pcap, split"
        )}
        for group, r in expected.items():
            before = int(r["original_flows"])
            after = int(r["included_flows"])
            check((seen[group], actual.get(group, 0)) == (before, after),
                  f"{group}：原库实读 {seen[group]}，新库实存 {actual.get(group, 0)}，"
                  f"预期分别为 {before}、{after}")
            print(f"{group[0]} | {group[1]} | 原库 {before:,} | 新库 {after:,}")

        # 打印正式结果的训练、测试总数。
        for split in ("train", "test"):
            total = sum(n for (_, s), n in actual.items() if s == split)
            print(f"{split} 合计：{total:,}")

    # 正式文件与临时文件在同一文件系统；核对成功后一次性替换。
    os.replace(staged, final)
print(f"全部核对通过，已发布：{final}")
