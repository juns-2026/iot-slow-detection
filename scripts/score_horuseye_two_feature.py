from collections import Counter
from pathlib import Path

import pandas as pd
from sklearn.ensemble import IsolationForest

plan = pd.read_csv("records/horuseye_evaluation_plan.csv")
batch = Path("results/horuseye/batch")
output = Path("results/horuseye/two_feature_metrics.csv")
features = ["pk_num", "sum_len"]
columns = ["protocol", "pk_num", "sum_len", "label"]

# 这些计数来自已完成的全量提取日志，用来检查读入的是同一批结果。
expected = {
    "BenignTraffic.pcap": (108965, 0),
    "DDoS-SlowLoris.pcap": (51863, 56917),
    "DictionaryBruteForce.pcap": (569, 1055),
    "Recon-PortScan.pcap": (18124, 15372),
    "DDoS-SYN_Flood.pcap": (1542862, 6400),
    "DDoS-UDP_Flood.pcap": (573552, 7438),
}

def file_for(index):
    # 文件编号从 1 开始，和清单中的数据行顺序一致。
    return batch / f"segment_{index + 1:02d}.csv"

def validate(table, labels, path):
    if not table["label"].isin(labels).all():
        raise ValueError(f"{path} 出现未预期的标签")
    if not table["protocol"].isin([6, 17]).all():
        raise ValueError(f"{path} 出现非 TCP/UDP 的协议")
    if not table["pk_num"].between(1, 15).all() or not table["sum_len"].gt(0).all():
        raise ValueError(f"{path} 出现异常的突发包数或字节数")

fit_rows = plan.loc[plan["role"].eq("fit")]
if len(plan) != 10 or len(fit_rows) != 1 or not fit_rows["source_pcap"].eq("BenignTraffic.pcap").all():
    raise ValueError("训练清单与已核对的分段计划不符")

train_path = file_for(fit_rows.index[0])
train = pd.read_csv(train_path, usecols=columns)
validate(train, {"benign"}, train_path)
if len(train) != 385952 or set(train["protocol"]) != {6, 17}:
    raise ValueError("正常训练突发数或协议覆盖不符")

# 固定模型参数。各协议使用全部正常训练突发作为拟合输入，
# Isolation Forest 每棵树最多抽取 5,000 个突发。
models = {}
for protocol, rows in train.groupby("protocol"):
    model = IsolationForest(
        n_estimators=200,
        max_samples=min(5000, len(rows)),
        contamination=0.15,
        random_state=114514,
        n_jobs=2,
    )
    models[protocol] = model.fit(rows[features].to_numpy())
    print(f"训练通过 | 协议 {protocol} | 正常突发 {len(rows):,}", flush=True)

scored, alarms, unassigned = Counter(), Counter(), Counter()
for index, row in plan.loc[plan["role"].eq("score")].iterrows():
    pcap = row["source_pcap"]
    path = file_for(index)
    benign = pcap == "BenignTraffic.pcap"
    wanted = "benign" if benign else "candidate"

    for table in pd.read_csv(path, usecols=columns, chunksize=100000):
        validate(table, {"benign"} if benign else {"candidate", "unassigned"}, path)
        unassigned[pcap] += int(table["label"].eq("unassigned").sum())
        selected = table.loc[table["label"].eq(wanted)]

        # 同一协议、同一组输入的预测相同，按出现次数累加告警。
        for protocol, group in selected.groupby("protocol"):
            histogram = group.groupby(features).size()
            values = histogram.index.to_frame(index=False).to_numpy()
            predicted = models[protocol].predict(values)
            alarms[pcap] += int(histogram.to_numpy()[predicted == -1].sum())
            scored[pcap] += len(group)

    print(f"评分完成 | {path.name} | {pcap}", flush=True)

if {pcap: (scored[pcap], unassigned[pcap]) for pcap in scored} != expected:
    raise ValueError(f"评分数与提取日志不一致：{dict(scored)} / {dict(unassigned)}")

results = []
for pcap in expected:
    kind = "正常误报率" if pcap == "BenignTraffic.pcap" else "候选告警率"
    rate = alarms[pcap] / scored[pcap]
    results.append((pcap, kind, scored[pcap], alarms[pcap],
                    scored[pcap] - alarms[pcap], unassigned[pcap], rate))
    print(f"{pcap} | {kind} {alarms[pcap]:,}/{scored[pcap]:,}"
          f" = {rate:.2%} | 未归属 {unassigned[pcap]:,}")

table = pd.DataFrame(results, columns=[
    "source_pcap", "metric", "scored_bursts", "alarmed_bursts",
    "non_alarmed_bursts", "unassigned_bursts", "rate",
])
temporary = output.with_suffix(".csv.tmp")
table.to_csv(temporary, index=False, lineterminator="\n")
temporary.replace(output)
print(f"已保存 {output}")
