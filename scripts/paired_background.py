"""Reproduce paired validation and score same-capture background on the VM."""
import argparse
from collections import Counter
from contextlib import closing
from pathlib import Path
from socket import inet_ntoa

import pandas as pd
from sklearn.tree import DecisionTreeClassifier

FEATURES = ("packet_count frame_bytes_total min_frame_bytes max_frame_bytes "
            "duration_ns iat_mean_us syn_count ack_count fin_count rst_count protocol_id").split()
EXTRA = "source_long_sparse_count"
KEY = ["src_ip", "src_port", "dst_ip", "dst_port"]
MODELS = ["single", "extended"]
OUT = Path("results/experiment3/background_v1")
PCAP = "DDoS-SlowLoris.pcap"


def save(table, name):
    path = OUT / name
    tmp = path.with_suffix(".tmp")
    table.to_csv(tmp, index=False, lineterminator="\n")
    tmp.replace(path)


def predict(models, table):
    table = table.copy()
    for name, model in models.items():
        table[name] = model.predict(table[list(model.feature_names_in_)])
    return table


def summary(group, frame):
    rows = []
    ticks = frame.groupby(["src_ip", "decision_ns"])[MODELS].max()
    for unit, x in [("flow", frame), ("source_tick", ticks)]:
        row = dict(group=group, unit=unit, n=len(x), single=int(x.single.sum()),
                   extended=int(x.extended.sum()), removed=int((x.single > x.extended).sum()),
                   added=int((x.single < x.extended).sum()))
        rows.append(row)
        print(f"{group} | {unit} | 分母 {len(x)} | 单流 {row['single']} | "
              f"加按源 {row['extended']} | 撤销 {row['removed']} | 新增 {row['added']}")
    return rows


def fit_and_verify(root):
    tables = []
    for label, stem in enumerate(["BenignTraffic", "DDoS-SlowLoris"]):
        table = pd.read_csv(root / "results/experiment3/paired" / f"{stem}_paired.csv")
        if not table.label.eq(label).all() or table.duplicated(KEY).any():
            raise ValueError(f"{stem} 标签或键异常")
        tables.append(table)
    data = pd.concat(tables, ignore_index=True)
    expected = {("fit", 0): 29337, ("fit", 1): 59329,
                ("validation", 0): 6440, ("validation", 1): 9916}
    if len(data) != sum(expected.values()) or data.groupby(["role","label"]).size().to_dict() != expected:
        raise ValueError("联合表分母变化")
    train = data[data.role == "fit"]
    models = {}
    for name, columns in zip(MODELS, [FEATURES, FEATURES + [EXTRA]]):
        model = DecisionTreeClassifier(max_depth=5, class_weight="balanced", random_state=42)
        models[name] = model.fit(train[columns], train.label)
    valid = predict(models, data[data.role == "validation"])
    rows = []
    for label, group in valid.groupby("label"):
        rows.extend(summary(["normal", "candidate"][label], group))
    counts = [(r["single"],r["extended"],r["removed"],r["added"]) for r in rows]
    if counts != [(36,32,4,0),(36,32,4,0),(9885,9908,6,29),(738,743,2,7)]:
        raise ValueError("验证计数与先前模型不一致，请检查版本和输入")
    save(pd.DataFrame(rows), "validation.csv")
    sources = valid.groupby(["label", "src_ip"]).agg(
        flows=("label","size"), ticks=("decision_ns","nunique"),
        single=("single","sum"), extended=("extended","sum")).reset_index()
    save(sources, "validation_sources.csv")
    return models


def background(root, models):
    from build_experiment3_paired_features import Prefix, Probe, NS, STEP, AGE, read_db
    from scapy.utils import RawPcapReader
    import dpkt

    with read_db("BenignTraffic.sqlite") as db:
        services = set(db.execute("SELECT DISTINCT src_ip,dst_ip,dst_port,protocol FROM flows WHERE split='train'"))
    with read_db("reviewed_flows.sqlite") as db:
        edges = db.execute("""SELECT DISTINCT start_utc,end_utc,src_ip,dst_ip
            FROM reviewed_flows WHERE source_pcap=? AND split='test'""", (PCAP,)).fetchall()
    segments = sorted({(a,b) for a,b,_,_ in edges})
    if len(segments) != 2:
        raise ValueError("预期两个测试时间段")
    groups = {}
    probes = []
    prefixes = {}
    with read_db("DDoS-SlowLoris.sqlite") as db:
        for i,(a,b) in enumerate(segments):
            involved = {ip for start,_,s,d in edges if start == a for ip in (s,d)}
            keys = {}
            for s,sp,d,dp,proto in db.execute("""SELECT src_ip,src_port,dst_ip,dst_port,protocol
                    FROM flows WHERE split='test' AND start_utc=? AND end_utc=?""", (a,b)):
                if s in involved or d in involved:
                    continue
                key = (s,sp,d,dp)
                token = (i,key,proto)
                if token in groups:
                    raise ValueError("重复五元组")
                groups[token] = (s,d,dp,proto) in services or (d,s,sp,proto) in services
                if proto == "TCP":
                    keys[key] = key
            probes.append(Probe(pd.Timestamp(a).value, pd.Timestamp(b).value, keys))
    if (len(groups),sum(groups.values())) != (7602,172):
        raise ValueError("背景分母与实验二不一致")
    previous = [p.start for p in probes]
    frames = Counter()
    with closing(RawPcapReader(str(root / "data/cic_iot_2023/raw/pcap" / PCAP))) as reader:
        if reader.linktype != 1:
            raise ValueError("预期以太网抓包")
        scale = 1 if reader.nano else 1000
        for number,(raw,meta) in enumerate(reader,1):
            if number % 200000 == 0:
                print(f"已扫描 {number:,} 帧", flush=True)
            now = int(meta.sec)*NS + int(meta.usec)*scale
            i = 0 if now < probes[1].start else 1
            probe = probes[i]
            if not probe.start <= now < probe.end:
                continue
            frames[i] += 1
            if now < previous[i]:
                raise ValueError("分段内时间乱序")
            previous[i] = now
            try:
                ip = dpkt.ethernet.Ethernet(raw).data
            except (dpkt.UnpackError, ValueError):
                continue
            if not isinstance(ip, dpkt.ip.IP) or ip.mf or ip.offset or not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            tcp = ip.data
            key = (inet_ntoa(ip.src),tcp.sport,inet_ntoa(ip.dst),tcp.dport)
            token = (i,key,"TCP")
            seen = key in probe.seen
            # Replay all traffic. Only reporting is restricted to the background cohort.
            probe.add(now,key,tcp.flags,bool(tcp.data))
            if not seen and key in probe.seen:
                deadline = probe.start + ((now+AGE-probe.start+STEP-1)//STEP)*STEP
                if deadline < probe.end:
                    prefixes[token] = Prefix(now,deadline)
            if token in prefixes:
                prefixes[token].add(now,meta.wirelen,tcp.flags)
    if [frames[0],frames[1]] != [434760,188355]:
        raise ValueError(f"分段帧数异常 {frames}")
    records = []
    observed = set()
    for i,probe in enumerate(probes):
        probe.advance(probe.end)
        for (key,value),count in probe.values.items():
            token = (i,key,"TCP")
            if count != 1 or token in observed:
                raise ValueError("重复观测")
            observed.add(token)
            prefix = prefixes[token]
            if not prefix.count or prefix.last >= prefix.deadline:
                raise ValueError("观测时刻异常")
            records.append([i+1,*key,prefix.deadline,groups[token],*prefix.features(),value])
    if observed != set(prefixes):
        raise ValueError("逐流关联失败")
    table = pd.DataFrame(records,columns=["segment",*KEY,"decision_ns","matched",*FEATURES,EXTRA])
    if table.empty:
        raise ValueError("无可评分背景样本")
    table = predict(models,table)
    rows = []
    for name,matched in [("outside",False),("matched",True)]:
        tokens = [t for t,m in groups.items() if not matched or m]
        tcp = sum(t[2]=="TCP" for t in tokens)
        seen = sum(proto=="TCP" and key in probes[i].seen for i,key,proto in tokens)
        chosen = table[table.matched] if matched else table
        print(f"{name} | 原始 {len(tokens)} | TCP {tcp} | 未匹配起始 {tcp-seen} | 段尾 {seen-len(chosen)}")
        for row in summary(name,chosen):
            row.update(original=len(tokens),tcp=tcp,missing_start=tcp-seen,near_end=seen-len(chosen))
            rows.append(row)
    save(table,"background_predictions.csv")
    save(pd.DataFrame(rows),"background.csv")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--validation-only",action="store_true")
    parser.add_argument("--root",type=Path,default=Path("."))
    args = parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    models = fit_and_verify(args.root)
    if not args.validation_only:
        if args.root.resolve()!=Path.cwd():
            raise SystemExit("请从项目根目录执行全量补测")
        background(args.root,models)
    print("已保存",OUT)
