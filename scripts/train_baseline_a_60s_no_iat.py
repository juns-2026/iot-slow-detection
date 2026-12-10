import sqlite3
from contextlib import closing
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # 虚拟机无需图形桌面，直接把图保存为文件。
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.tree import DecisionTreeClassifier, export_text

# 根据脚本位置找到项目，分别定位正式流库、审核计数表和结果目录。
root = Path(__file__).resolve().parents[1]
data = root / "results/scenario_flow_features_60s/all"
out = root / "results/baseline_a_60s_no_iat"
out.mkdir(parents=True, exist_ok=True)

# 固定类别顺序，保证指标表、混淆矩阵和图中的类别能对应起来。
labels = ["BENIGN", "DDOS-SYN_FLOOD", "DDOS-UDP_FLOOD",
          "DDOS-SLOWLORIS", "DICTIONARYBRUTEFORCE", "RECON-PORTSCAN"]

# 只从这份白名单取模型输入。地址、端口、文件名和绝对时间均未列入。
features = ["packet_count", "frame_bytes_total", "min_frame_bytes",
            "max_frame_bytes", "duration_ns",
            "syn_count", "ack_count", "fin_count", "rst_count", "protocol_id"]

# 从验收表取得每个类别在每个划分中应有的行数。
inventory = pd.read_csv(data / "sample_counts_reviewed.csv")
expected = inventory.set_index(["split", "scenario_label"])["included_flows"]
expected_keys = {(s, label) for s in ("train", "test") for label in labels}
if len(expected) != 12 or set(expected.index) != expected_keys:
    raise ValueError("审核计数表缺组、有重复行或类别名不一致")

# IAT 由 PCAP 重算的时长和间隔数得出，纳秒除以 1000 转为微秒。
# 单包流没有间隔，在模型输入中用 -1 表示缺失；真实零间隔仍然保留为 0。
# TCP 和 UDP 分别编码为 6 和 17；其他协议返回 NULL，后面的检查会报错。
query = """
    SELECT evaluation_label,
           packet_count, frame_bytes_total, min_frame_bytes, max_frame_bytes,
           duration_ns,
           CASE WHEN packet_count = 1 AND iat_gap_count = 0 THEN -1.0
                WHEN packet_count > 1 AND iat_gap_count = packet_count - 1
                THEN duration_ns / (1000.0 * iat_gap_count)
           END AS iat_mean_us,
           syn_count, ack_count, fin_count, rst_count,
           CASE protocol WHEN 'TCP' THEN 6 WHEN 'UDP' THEN 17 END AS protocol_id
    FROM reviewed_flows WHERE split = ?
"""

def load_split(db, split):
    # 按审核表的数量一次分配数组。分批读取 SQLite，减少虚拟机内存占用。
    required = expected.loc[split].reindex(labels).to_numpy(dtype=int)
    n = int(required.sum())
    x = np.empty((n, len(features)), dtype=np.float32)
    y = np.empty(n, dtype=np.int8)
    position = 0

    for chunk in pd.read_sql_query(query, db, params=(split,), chunksize=50000):
        # 按白名单顺序读取特征；标签单独编码，不进入特征矩阵。
        matrix = chunk[features].to_numpy(dtype=np.float32)
        codes = pd.Categorical(chunk["evaluation_label"], categories=labels).codes
        end = position + len(chunk)
        if end > n or (codes < 0).any() or not np.isfinite(matrix).all():
            raise ValueError(f"{split} 出现超额行、未知标签或无效特征")
        x[position:end] = matrix
        y[position:end] = codes
        position = end

    # 逐类核对真正进入模型的行数，总数相等但类别错位也会报错。
    if position != n or not np.array_equal(np.bincount(y, minlength=6), required):
        raise ValueError(f"{split} 的实际类别计数与审核表不一致")
    print(f"{split}：六类计数逐项通过，共 {n:,} 条", flush=True)
    return x, y

# 只读打开正式库。先核对两组计数，再开始训练。
db_path = data / "reviewed_flows.sqlite"
with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
    x_train, y_train = load_split(db, "train")
    x_test, y_test = load_split(db, "test")

# 固定实验设置：深度上限为 5，按训练集类别频数做反向加权。
# 加权是本次明确选择的设置，目的是让少数类也影响分裂；测试集保持原样。
tree = DecisionTreeClassifier(max_depth=5, class_weight="balanced", random_state=42)
print("开始训练深度上限为 5 的决策树", flush=True)
tree.fit(x_train, y_train)
pred = tree.predict(x_test)

# 混淆矩阵的行是真实类别，列是预测类别。第 0 类为 BENIGN。
ids = np.arange(len(labels))
cm = confusion_matrix(y_test, pred, labels=ids)
precision, recall, f1, support = precision_recall_fscore_support(
    y_test, pred, labels=ids, zero_division=0
)
matrix_table = pd.DataFrame(cm, index=labels, columns=labels)
matrix_table.to_csv(out / "confusion_matrix.csv", index_label="true_label")

# 每类一行。“分错类别”包含所有错分；“攻击判正常”只数落入 BENIGN 列的攻击。
metrics = pd.DataFrame({"label": labels, "test_flows": support,
                        "precision": precision, "recall": recall, "f1": f1,
                        "wrong_class": support - np.diag(cm)})
metrics["attack_as_benign"] = pd.array([pd.NA, *cm[1:, 0]], dtype="Int64")
metrics["attack_alarm_rate"] = [np.nan, *(1 - cm[1:, 0] / support[1:])]
metrics.to_csv(out / "per_class_metrics.csv", index=False)

# 正常误报率的分母是全部正常测试流；分子是其中被判为任意攻击的数量。
false_alarms = int(support[0] - cm[0, 0])
print(metrics.to_string(index=False, float_format=lambda v: f"{v:.4f}"))
print(f"正常误报率：{false_alarms:,}/{support[0]:,} = {false_alarms/support[0]:.2%}")
print(f"总体准确率：{cm.trace()/cm.sum():.2%} | 六类平均召回率：{recall.mean():.2%}")

# 保存树的实际分裂规则和特征重要性，后面结合混淆矩阵分析原因。
(out / "tree_rules.txt").write_text(export_text(tree, feature_names=features), encoding="utf-8")
importance = pd.Series(tree.feature_importances_, index=features, name="importance")
importance.sort_values(ascending=False).to_csv(out / "feature_importance.csv", index_label="feature")

# 按任务书顺序画基线 A：左侧是两种洪泛，右侧是慢速和低量场景。
fig, ax = plt.subplots(figsize=(8, 4))
bars = ax.bar(["SYN flood", "UDP flood", "Slowloris", "Brute force", "Port scan"],
              recall[1:], color=["#39739b"] * 2 + ["#bf743f"] * 3)
for bar, value in zip(bars, recall[1:]):
    ax.text(bar.get_x() + bar.get_width()/2, value + 0.015,
            f"{value:.1%}", ha="center", fontsize=9)
ax.set_ylim(0, 1.10)
ax.set_ylabel("Recall for the correct attack class")
ax.set_title("Baseline A: depth-limited decision tree (60 s windows, without IAT)")
fig.tight_layout()
fig.savefig(out / "baseline_a_recall.pdf")
plt.close(fig)
print(f"结果目录：{out}")
