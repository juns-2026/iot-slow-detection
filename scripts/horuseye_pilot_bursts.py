import ast
from collections import Counter
from pathlib import Path

import pandas as pd

upstream = Path("/home/p4/experiments/HorusEye-v1.0.1/pcap_process")
pilot = Path("results/horuseye/pilot")

# 只加载上游的导入语句和函数定义，跳过文件底部的批处理入口。
def load_functions(filename):
    path = upstream / filename
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    if filename == "extract_flow_size.py":
        # 只找官方突发提取函数内的 five_tuple 赋值。
        function = next(node for node in tree.body
                        if isinstance(node, ast.FunctionDef)
                        and node.name == "extract_flow_size_burst")
        assignments = [
            node for node in ast.walk(function)
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "five_tuple"
                    for target in node.targets)
        ]
        if len(assignments) != 1:
            raise SystemExit(f"突发函数里的 five_tuple 赋值有 {len(assignments)} 处")

        # 保留字段顺序，把端口和协议号写成旧解析器可读的普通整数。
        expression = ast.parse(
            'str([str(df["srcIP"].iloc[i]), int(df["srcPort"].iloc[i]), '
            'str(df["dstIP"].iloc[i]), int(df["dstPort"].iloc[i]), '
            'int(df["protocol"].iloc[i])])',
            mode="eval",
        ).body
        assignment = assignments[0]
        assignment.value = ast.copy_location(expression, assignment.value)
        ast.fix_missing_locations(tree)
    selected = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef)):
            selected.append(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            # 只保留静态赋值，例如布尔开关和数字常量。
            # 跳过需要执行函数的初始化，以及文件底部的批处理调用。
            try:
                ast.literal_eval(node.value)
            except (ValueError, TypeError):
                continue
            selected.append(node)
    tree.body = selected
    namespace = {"__file__": str(path), "__name__": "horuseye_pilot_upstream"}
    exec(compile(tree, str(path), "exec"), namespace)
    return namespace

pcap2csv = load_functions("pcap2csv_attack.py")["pcap2csv"]
extract = load_functions("extract_flow_size.py")["extract_flow_size_burst"]

# 列名和顺序来自官方 new_extract()；PCAP 字段值由官方转换函数生成。
columns = [
    "time", "srcIP", "srcPort", "dstIP", "dstPort", "protocol",
    "ip_ihl", "ip_tos", "ip_flags", "ip_ttl", "tcp_dataofs", "tcp_flag",
    "tcp_window", "udp_len", "length", "srcMAC", "dstMAC",
]

# 在这个独立进程中兼容官方突发函数使用的旧 DataFrame.append 接口。
if not hasattr(pd.DataFrame, "append"):
    def append_frame(frame, other):
        return pd.concat([frame, other], axis=0)
    pd.DataFrame.append = append_frame

for name in ("benign_train_10s", "benign_test_10s", "slowloris_test_10s"):
    pcap = pilot / f"{name}.pcap"
    packet_csv = pilot / f"{name}_packets.psv"
    decoded_csv = pilot / f"{name}_decoded.csv"
    burst_csv = pilot / f"{name}_bursts.csv"
    print(f"开始转换 {pcap.name}", flush=True)

    # 调用官方转换函数，保留其时间、长度、端口和 MAC 的取值口径。
    pcap2csv(str(pcap), str(packet_csv))

    # 用当前 pandas 的接口按点拆出 IPv4 的四段，生成官方突发函数需要的列。
    packets = pd.read_csv(packet_csv, sep="|", names=columns)
    for side in ("src", "dst"):
        address = packets.pop(f"{side}IP").astype("string")
        octets = address.str.split(".", n=3, expand=True, regex=False)
        if octets.shape[1] != 4:
            raise SystemExit(f"{name} 的 {side}IP 未解析为四段，请检查包级输出")
        octets.columns = [f"{side}Addr{i}" for i in range(1, 5)]
        packets = pd.concat([packets, octets], axis=1)
    packets.to_csv(decoded_csv, index=False)

    # 分开统计进入官方聚合的 TCP/UDP 包和最终写入突发的包。
    eligible = packets.loc[packets["protocol"].isin([6, 17])].dropna()
    if eligible.empty:
        raise SystemExit(f"{name} 没有可用于突发提取的 TCP/UDP 包")

    # 1 秒间隔阈值、14 的计数阈值沿用上游设置；文件结束时结算剩余突发。
    extract(str(decoded_csv), str(burst_csv), 1, True, Counter(), 14)
    bursts = pd.read_csv(burst_csv)
    observed = int(bursts["pk_num"].sum())
    if bursts.empty or not 0 < observed <= len(eligible):
        raise SystemExit(f"{name} 的突发输出或包数异常")

    print(f"{name} | 包级记录 {len(packets):,} | 提取输入 {len(eligible):,}"
          f" | 突发 {len(bursts):,} | 突发内包数 {observed:,}"
          f" | 未计入突发 {len(eligible) - observed:,}", flush=True)
    print(bursts[["udp_tcp", "pk_num", "sum_len"]].head(5).to_string(index=False))
