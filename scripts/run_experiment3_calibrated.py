import sqlite3
from contextlib import closing
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

# 复用基线的类别顺序和特征 SQL，加载到原脚本开始训练之前。
script = Path("scripts/train_baseline_a.py").resolve()
source = script.read_text(encoding="utf-8")
marker = 'db_path = data / "reviewed_flows.sqlite"'
if source.count(marker) != 1:
    raise SystemExit("A 线脚本入口与预期不符")
base = {"__file__": str(script), "__name__": "__main__"}
exec(compile(source.split(marker, 1)[0], str(script), "exec"), base)

root = Path("results/scenario_flow_features/all").resolve()
out = Path("results/experiment3").resolve()
labels = base["labels"]
normal = labels.index("BENIGN")
original_features = base["features"]
history = [
    "prior_flows_10s", "prior_flows_60s",
    "prior_dst_ports_60s", "prior_same_dst_port_60s",
]
key = "source_pcap, split, start_utc, src_ip, src_port, dst_ip, dst_port, protocol"
cut = """(CAST(strftime('%s', start_utc) AS INTEGER) * 1000000000
          + (CAST(strftime('%s', end_utc) AS INTEGER)
             - CAST(strftime('%s', start_utc) AS INTEGER)) * 800000000)"""
conditions = {
    "fit": f"""split = 'train' AND
               (evaluation_label <> 'BENIGN' OR last_ns < {cut})""",
    "calibration": f"""split = 'train' AND evaluation_label = 'BENIGN'
                       AND first_ns >= {cut}""",
    "test": "split = 'test'",
}
if base["query"].count("FROM reviewed_flows WHERE split = ?") != 1:
    raise SystemExit("原特征查询与预期不符")


def load(db, role):
    query = base["query"].replace(
        "SELECT evaluation_label,",
        "SELECT evaluation_label, " + ", ".join(history) + ",",
    ).replace(
        "FROM reviewed_flows WHERE split = ?",
        "FROM with_history WHERE " + conditions[role],
    )
    rows = pd.read_sql_query(query, db)
    matrix = rows[original_features + history].to_numpy(dtype=np.float32)
    classes = pd.Categorical(rows["evaluation_label"], categories=labels).codes
    if not np.isfinite(matrix).all() or (classes < 0).any():
        raise SystemExit(f"{role} 有缺失特征或未知类别")
    return matrix, classes


uri = (root / "reviewed_flows.sqlite").as_uri() + "?mode=ro"
with closing(sqlite3.connect(uri, uri=True)) as db:
    db.execute("ATTACH DATABASE ? AS hist",
               ((out / "source_history.sqlite").as_uri() + "?mode=ro",))
    db.execute(f"""
        CREATE TEMP VIEW with_history AS
        SELECT f.*, {", ".join("h." + col for col in history)}
        FROM main.reviewed_flows AS f
        LEFT JOIN hist.source_history AS h USING ({key})
    """)
    x_fit, y_fit = load(db, "fit")
    x_cal, y_cal = load(db, "calibration")
    x_test, y_test = load(db, "test")

if (len(x_fit), int((y_fit == normal).sum()), len(x_cal), len(x_test)) != (
    1538535, 145117, 31665, 477927
):
    raise SystemExit("拟合、校准或测试样本数与预期不符")
if set(y_fit) != set(range(len(labels))) or not (y_cal == normal).all():
    raise SystemExit("拟合或校准标签与预期不符")

results = []
for name, width in (
    ("original_features", len(original_features)),
    ("plus_source_history", len(original_features) + len(history)),
):
    print(f"开始拟合 {name}", flush=True)
    tree = DecisionTreeClassifier(max_depth=5, class_weight="balanced", random_state=42)
    tree.fit(x_fit[:, :width], y_fit)
    normal_col = list(tree.classes_).index(normal)

    # 用 1 - 正常类分数排序。按校准集排序位置选阈值，保留并列分数。
    cal_score = 1.0 - tree.predict_proba(x_cal[:, :width])[:, normal_col]
    budget = len(cal_score) // 10
    threshold = np.sort(cal_score)[len(cal_score) - budget - 1]
    cal_hits = int((cal_score > threshold).sum())
    if cal_hits > budget:
        raise SystemExit("校准误报超过 10% 上限")

    test_score = 1.0 - tree.predict_proba(x_test[:, :width])[:, normal_col]
    alarm = test_score > threshold
    print(f"{name} | 阈值 {threshold:.6f} | 校准误报 "
          f"{cal_hits:,}/{len(y_cal):,} = {cal_hits/len(y_cal):.2%}")
    for code, label in enumerate(labels):
        mask = y_test == code
        total, hits = int(mask.sum()), int(alarm[mask].sum())
        results.append((name, label, total, hits, hits / total,
                        threshold, len(y_cal), cal_hits))
        print(f"  {label} | {hits:,}/{total:,} = {hits/total:.2%}")

path = out / "source_comparison_calibrated.csv"
pd.DataFrame(results, columns=[
    "model", "label", "test_flows", "test_alarms", "test_alarm_rate",
    "threshold", "calibration_flows", "calibration_false_alarms",
]).to_csv(path, index=False, lineterminator="\n")
print(f"已保存 {path}")
