"""在 iot_slow_detection 项目根目录运行。输出的是待核验流表。"""
import csv
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

# 使用上一步已核对的切分表和原始文件，所有路径都相对于项目根目录。
manifest = Path("records/pcap_time_split_draft.csv")
source = Path("data/cic_iot_2023/raw/pcap/DictionaryBruteForce.pcap")
extractor = Path("scripts/extract_pilot_flows.py")
out = Path("results/bruteforce_test_audit")
for required in (manifest, source, extractor):
    if not required.is_file():
        sys.exit(f"缺少 {required}，请检查文件位置和当前工作目录")

# 找出这个场景的测试段。当前草案恰好有一段，防止切分变更时漏读。
with manifest.open(newline="", encoding="utf-8-sig") as f:
    matches = [r for r in csv.DictReader(f)
               if r["source_pcap"] == source.name and r["split"] == "test"]
if len(matches) != 1:
    sys.exit(f"查到 {len(matches)} 个测试段，本例要求当前草案中的单个测试段")
segment = matches[0]
start = datetime.fromisoformat(segment["start_utc_inclusive"])
end = datetime.fromisoformat(segment["end_utc_exclusive"])
expected = int(segment["frame_count"])

# 这里的边界均为整秒 UTC。过滤器保留起点，排除终点。
if start.utcoffset() is None or end.utcoffset() is None or start.microsecond or end.microsecond:
    sys.exit("时间边界需要带时区并对齐到整秒")
time_filter = f"frame.time_epoch >= {int(start.timestamp())} && frame.time_epoch < {int(end.timestamp())}"
out.mkdir(parents=True, exist_ok=True)

with TemporaryDirectory(dir=out) as work:
    work = Path(work)
    cut = work / "bruteforce_test.pcap"
    raw_flows = work / "flows.csv"

    # 离线裁出测试段，读取每帧的编号核对总帧数；失败就停止。
    subprocess.run(["tshark", "-n", "-r", str(source), "-Y", time_filter,
                    "-F", "pcap", "-w", str(cut)], check=True)
    frames = subprocess.check_output(["tshark", "-n", "-r", str(cut),
                                      "-T", "fields", "-e", "frame.number"])
    actual = len(frames.splitlines())
    if actual != expected:
        sys.exit(f"帧数不符：草案 {expected}，实际 {actual}")

    # 复用已经与 tshark 对照过的 Scapy 脚本；沿用当前虚拟环境的 Python。
    subprocess.run([sys.executable, str(extractor), str(cut), str(raw_flows)], check=True)

    # 每行是一条单向五元组。为每行附上来源、场景和待核验的标签栏。
    groups = Counter()
    kept = 0
    flow_count = 0
    draft = work / "flows_unreviewed.csv"
    with raw_flows.open(newline="", encoding="utf-8") as inp, draft.open(
        "w", newline="", encoding="utf-8"
    ) as dst:
        reader = csv.DictReader(inp)
        extra = ["split", "scenario_label", "review_status", "flow_label", "evidence_ref"]
        writer = csv.DictWriter(dst, fieldnames=[*reader.fieldnames, *extra])
        writer.writeheader()
        for row in reader:
            row.update(source_pcap=source.name, split="test",
                       scenario_label="DICTIONARYBRUTEFORCE", review_status="unreviewed",
                       flow_label="", evidence_ref="")
            writer.writerow(row)
            flow_count += 1
            kept += int(row["packet_count"])
            groups[(row["protocol"], row["src_ip"], row["dst_ip"], row["dst_port"])] += 1

    # 只在裁剪和提取都成功后发布输出；人工复核请另存 flows_reviewed.csv。
    cut.replace(out / cut.name)
    draft.replace(out / draft.name)

print(f"测试段：{start.isoformat()} 至 {end.isoformat()}（左闭右开）")
print(f"切片帧数={actual}，纳入帧数={kept}，跳过={actual-kept}，单向流数={flow_count}")
print("场景标签已记录；逐流核验待做。以下五组按单向流数排序：")
for (protocol, src, dst, port), n in groups.most_common(5):
    print(f"  {protocol}  {src} -> {dst}:{port}  {n} 条")
print(f"待核验流表：{out / 'flows_unreviewed.csv'}")
