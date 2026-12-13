import sqlite3
from contextlib import closing
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import confusion_matrix

# 复用原 A 线的特征、切分和训练代码，执行到预测完成为止。
script = Path("scripts/train_baseline_a.py").resolve()
source = script.read_text(encoding="utf-8")
marker = "pred = tree.predict(x_test)"
if source.count(marker) != 1:
    raise SystemExit("原 A 线训练入口与预期不符")
scope = {"__file__": str(script), "__name__": "__main__"}
exec(compile(source.split(marker, 1)[0] + marker, str(script), "exec"), scope)

labels = scope["labels"]
normal = labels.index("BENIGN")
baseline = scope["tree"]
base_prediction = scope["pred"]
base_truth = scope["y_test"]
reference = pd.read_csv("results/baseline_a/confusion_matrix.csv", index_col=0)
actual = confusion_matrix(base_truth, base_prediction, labels=range(len(labels)))
if not np.array_equal(actual, reference.loc[labels, labels].to_numpy()):
    raise SystemExit("原 A 线混淆矩阵未复现")
print("原 A 线混淆矩阵逐格复现通过", flush=True)
del scope["x_train"], scope["x_test"], scope["y_train"]

data = Path("results/scenario_flow_features/all").resolve()
out = Path("results/experiment3").resolve()
history = out / "source_history.sqlite"
base_features = scope["features"].copy()
extra = ["prior_flows_10s", "prior_flows_60s",
         "prior_dst_ports_60s", "prior_same_dst_port_60s"]
key = "source_pcap, split, start_utc, src_ip, src_port, dst_ip, dst_port, protocol"
original_query = scope["query"]
if original_query.count("FROM reviewed_flows") != 1:
    raise SystemExit("原 A 线特征查询与预期不符")


def open_ro(path):
    return closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True))


def join_history(db, table):
    # 用完整原流键关联。保留未匹配行，让缺失特征触发检查。
    db.execute("ATTACH DATABASE ? AS hist", (history.as_uri() + "?mode=ro",))
    added = ", ".join(f"h.{name}" for name in extra)
    db.execute(f"""
        CREATE TEMP VIEW with_history AS
        SELECT f.*, {added}
        FROM main.{table} AS f
        LEFT JOIN hist.source_history AS h USING ({key})
    """)


new_query = original_query.replace(
    "SELECT evaluation_label,", "SELECT evaluation_label, " + ", ".join(extra) + ",",
).replace("FROM reviewed_flows", "FROM with_history")
scope["query"] = new_query
scope["features"] = base_features + extra

# A 线原加载函数会逐类检查行数，并拒绝缺失或无穷的特征。
with open_ro(data / "reviewed_flows.sqlite") as db:
    join_history(db, "reviewed_flows")
    x_train, y_train = scope["load_split"](db, "train")
    x_test, y_test = scope["load_split"](db, "test")

print("开始训练加入按源历史特征的决策树", flush=True)
enhanced = clone(baseline).fit(x_train, y_train)
new_prediction = enhanced.predict(x_test)
del x_train, y_train, x_test

# 重建实验二补测中相同的两个背景候选组。
with open_ro(data / "reviewed_flows.sqlite") as db:
    endpoints = pd.read_sql_query("""
        SELECT DISTINCT start_utc, src_ip, dst_ip
        FROM reviewed_flows
        WHERE split = 'test' AND source_pcap = 'DDoS-SlowLoris.pcap'
    """, db)
with open_ro(data / "BenignTraffic.sqlite") as db:
    normal_services = set(db.execute("""
        SELECT DISTINCT src_ip, dst_ip, dst_port, protocol
        FROM flows WHERE split = 'train'
    """))

background_query = new_query.replace(
    "SELECT evaluation_label,",
    "SELECT start_utc, src_ip, src_port, dst_ip, dst_port, protocol,",
)
with open_ro(data / "DDoS-SlowLoris.sqlite") as db:
    join_history(db, "flows")
    all_flows = pd.read_sql_query(background_query, db, params=("test",))

outside = pd.Series(False, index=all_flows.index)
for start, group in endpoints.groupby("start_utc"):
    involved = set(group["src_ip"]) | set(group["dst_ip"])
    outside |= (all_flows["start_utc"].eq(start)
                & ~all_flows["src_ip"].isin(involved)
                & ~all_flows["dst_ip"].isin(involved))
background = all_flows.loc[outside].copy()
matched = pd.Series([
    (src, dst, dport, proto) in normal_services
    or (dst, src, sport, proto) in normal_services
    for src, sport, dst, dport, proto in background[
        ["src_ip", "src_port", "dst_ip", "dst_port", "protocol"]
    ].itertuples(index=False, name=None)
], index=background.index)

if (len(background), int(matched.sum())) != (7602, 172):
    raise SystemExit("背景候选分母与实验二补测不一致")
matrix = background[base_features + extra].to_numpy(dtype=np.float32)
if not np.isfinite(matrix).all():
    raise SystemExit("背景候选存在未关联的历史特征")
base_bg = baseline.predict(matrix[:, :len(base_features)]) != normal
new_bg = enhanced.predict(matrix) != normal
if (int(base_bg.sum()), int(base_bg[matched.to_numpy()].sum())) != (709, 6):
    raise SystemExit("原 A 线背景告警数未复现")

rows = []


def record(cohort, base_hits, new_hits, total):
    rows.append((cohort, total, base_hits, new_hits, base_hits / total, new_hits / total))
    print(f"{cohort} | {total:,} 条 | 原 A {base_hits:,}（{base_hits/total:.2%}）"
          f" | 加历史特征 {new_hits:,}（{new_hits/total:.2%}）")


for code, label in enumerate(labels):
    old_mask, new_mask = base_truth == code, y_test == code
    n = int(old_mask.sum())
    if n != int(new_mask.sum()):
        raise SystemExit(f"{label} 的测试分母不一致")
    record(label, int((base_prediction[old_mask] != normal).sum()),
           int((new_prediction[new_mask] != normal).sum()), n)

record("背景候选", int(base_bg.sum()), int(new_bg.sum()), len(background))
mask = matched.to_numpy()
record("正常记录支持的背景候选", int(base_bg[mask].sum()),
       int(new_bg[mask].sum()), int(mask.sum()))

path = out / "source_comparison.csv"
temporary = path.with_suffix(".csv.tmp")
pd.DataFrame(rows, columns=[
    "cohort", "flows", "baseline_alarms", "enhanced_alarms",
    "baseline_alarm_rate", "enhanced_alarm_rate",
]).to_csv(temporary, index=False, lineterminator="\n")
temporary.replace(path)
print(f"已保存 {path}")
