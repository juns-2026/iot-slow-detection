from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, balanced_accuracy_score, classification_report
from sklearn.tree import DecisionTreeClassifier

# 只使用刚才从 Label 列里实际读到的六个值。
targets = [
    "BENIGN", "DDOS-SLOWLORIS", "DICTIONARYBRUTEFORCE",
    "RECON-PORTSCAN", "DDOS-SYN_FLOOD", "DDOS-UDP_FLOOD",
]

# 按之前约定的顺序列出五份文件，方便固定训练和测试的范围。
folder = Path("data/cic_iot_2023/raw/csv_merged")
paths = [folder / f"Merged{number:02d}.csv" for number in range(1, 6)]

def load_rows(files):
    # 只读 IAT 和 Label。其他列不会进入这次实验。
    tables = [pd.read_csv(path, usecols=["IAT", "Label"]) for path in files]
    rows = pd.concat(tables, ignore_index=True)

    # 保留六个目标类别，再将 IAT 转成数值。
    rows = rows.loc[rows["Label"].isin(targets)].copy()
    rows["IAT"] = pd.to_numeric(rows["IAT"], errors="coerce")

    # 记录有多少行因 IAT 为空、无法解析或为无穷大而被排除。
    valid = np.isfinite(rows["IAT"])
    print(f"六类共 {len(rows):,} 行，其中无效 IAT {int((~valid).sum()):,} 行")
    return rows.loc[valid]

# 前三份训练，后两份测试。先打印实际用于模型的数量。
print("训练：Merged01–03")
train = load_rows(paths[:3])
print("测试：Merged04–05")
test = load_rows(paths[3:])

for name, rows in [("训练", train), ("测试", test)]:
    counts = rows["Label"].value_counts().reindex(targets, fill_value=0)
    print(f"{name}有效行数：{counts.to_dict()}")
    if (counts == 0).any():
        raise SystemExit(f"{name}组有类别缺少有效 IAT，请检查上面的计数")

# 建一棵深度最多为 5 的决策树。训练时提高稀少类别的相对权重。
tree = DecisionTreeClassifier(max_depth=5, class_weight="balanced", random_state=42)

# IAT 是唯一输入，Label 是训练时提供的答案。
tree.fit(train[["IAT"]], train["Label"])

# 测试时只把 IAT 交给树，再把它猜出的类别和真实 Label 对比。
predicted = tree.predict(test[["IAT"]])
print(f"\n总体准确率：{accuracy_score(test['Label'], predicted):.2%}")
print(f"平衡准确率：{balanced_accuracy_score(test['Label'], predicted):.2%}")
print(classification_report(test["Label"], predicted, labels=targets,
                            digits=4, zero_division=0))
