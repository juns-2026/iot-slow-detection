from pathlib import Path
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

# 沿用上次实验的特征清单与连接状态维护逻辑。
from paired_background import FEATURES, EXTRA, KEY
from probe_slow_connections import Probe, packets, AGE, RECENT

out = Path("results/experiment3/ablation_v1")
out.mkdir(parents=True, exist_ok=True)

manifest = pd.read_csv("records/pcap_time_split_draft.csv")
paired = out.parent / "paired"

# 读取上一轮同场景背景样本。
bg = pd.read_csv(
    out.parent / "background_v1/background_predictions.csv"
)
bg["role"] = "background"
bg["label"] = -1


class Audit(Probe):
    def advance(self, now):
        # 每到一个判定时刻，检查当前连接自身是否参与聚合。
        while self.tick <= now and self.tick < self.end:
            tick = self.tick
            tasks = self.pending.get(tick, [])

            # 复用原始程序的连接过期与聚合计算。
            super().advance(tick)

            for key, src in tasks:
                state = self.active.get(key)
                own = 0

                if state:
                    born, last, stage, older, recent = state

                    own = int(
                        stage == 3
                        and tick - born >= AGE
                        and (older is None or older < tick - RECENT)
                    )

                self.result[key] = (tick, own)


def replay(name, part, start, end):
    # 使用上一轮已经确定的样本集合。
    keys = list(
        part[KEY].itertuples(index=False, name=None)
    )

    if len(set(keys)) != len(keys):
        raise ValueError("段内存在重复五元组")

    probe = Audit(start, end, {k: k for k in keys})
    probe.result = {}

    path = Path("data/cic_iot_2023/raw/pcap") / name

    print(
        f"\n开始回放 {name} | "
        f"{part.role.iloc[0]} | {len(part):,} 条",
        flush=True
    )

    # 全部有效TCP包参与状态更新。
    for i, packet in enumerate(packets(path, start, end), 1):
        probe.add(*packet)

        if i % 200000 == 0:
            print(f"已处理 {i:,} 个 TCP 包", flush=True)

    probe.advance(end)

    totals = {
        k: v
        for (k, v), n in probe.values.items()
        if n == 1
    }

    # 核对每一条样本是否正确关联。
    if set(totals) != set(keys) or len(probe.values) != len(keys):
        raise ValueError("观测样本与原表不一致")

    result = part.copy()

    # 核对完整聚合数量。
    if [totals[k] for k in keys] != part[EXTRA].tolist():
        raise ValueError("逐流聚合计数不一致")

    # 核对判定时刻。
    if [probe.result[k][0] for k in keys] != part.decision_ns.tolist():
        raise ValueError("判定时刻不一致")

    # 当前连接自身贡献。
    result["own"] = [probe.result[k][1] for k in keys]

    # 完整聚合数量减去自身贡献。
    result["others"] = result[EXTRA] - result.own

    if result.others.min() < 0:
        raise ValueError("扣除自身贡献后出现负数")

    print(
        f"逐流核对通过 | 自身命中 {result.own.sum():,} 条",
        flush=True
    )

    return result


parts = []

for stem in ["BenignTraffic", "DDoS-SlowLoris"]:
    name = stem + ".pcap"

    data = pd.read_csv(paired / (stem + "_paired.csv"))

    plan = manifest[
        manifest.source_pcap == name
    ].sort_values("start_utc_inclusive")

    for split in ["train", "test"]:

        # 正常正式测试段继续保留。
        if split == "test" and stem == "BenignTraffic":
            continue

        rows = plan[plan.split == split]

        for i, row in enumerate(rows.itertuples(), 1):
            start = pd.Timestamp(row.start_utc_inclusive).value
            end = pd.Timestamp(row.end_utc_exclusive).value

            if split == "train":
                cut = start + (end - start) * 4 // 5

                parts.append(
                    replay(name, data[data.role == "fit"], start, cut)
                )

                parts.append(
                    replay(
                        name,
                        data[data.role == "validation"],
                        cut, end
                    )
                )

            elif (bg.segment == i).any():
                parts.append(
                    replay(name, bg[bg.segment == i], start, end)
                )

df = pd.concat(parts, ignore_index=True)

train = df[df.role == "fit"]
test = df[df.role != "fit"].copy()

if len(train) != 88666 or len(test) != 17135:
    raise ValueError("训练或评估分母发生变化")

print(f"\n拟合样本 {len(train):,}")
print(f"评估样本 {len(test):,}")

# 四组实验仅改变输入特征。
settings = {
    "A": [],
    "B": ["own"],
    "C": ["others"],
    "D": [EXTRA],
}

for model, cols in settings.items():
    print(f"开始训练模型 {model}", flush=True)

    tree = DecisionTreeClassifier(
        max_depth=5,
        class_weight="balanced",
        random_state=42
    )

    tree.fit(train[FEATURES + cols], train.label)

    test[model] = tree.predict(test[FEATURES + cols])

groups = {
    "正常": test.label == 0,
    "候选": test.label == 1,
    "背景": test.label == -1
}

rows = []

# A组与D组必须复现上一轮结果。
expected_counts = [
    (6440, 36, 32),
    (9916, 9885, 9908),
    (779, 19, 18)
]

for (name, mask), expected in zip(groups.items(), expected_counts):
    g = test[mask]

    if (len(g), g.A.sum(), g.D.sum()) != expected:
        raise ValueError(name + " 原模型计数不一致")

    if name == "背景":
        if not (g.A.eq(g.single) & g.D.eq(g.extended)).all():
            raise ValueError("背景逐流预测不一致")

    # 同时保留逐流和按源判定时刻两种统计。
    ticks = g.groupby(
        ["src_ip", "decision_ns"]
    )[list("ABCD")].max()

    for unit, x in [("流", g), ("源时刻", ticks)]:
        rows.append([
            name, unit, len(x),
            *x[list("ABCD")].sum().tolist(),
            int((x.A > x.C).sum()),
            int((x.A < x.C).sum())
        ])

report = pd.DataFrame(
    rows,
    columns=[
        "组", "单位", "总数",
        "A", "B", "C", "D",
        "A到C撤销", "A到C新增"
    ]
)

print("\n四组消融实验结果")
print(report.to_string(index=False))

print("\n四组告警比例")

for _, row in report.iterrows():
    rates = " | ".join(
        f"{model} {row[model]/row['总数']:.3%}"
        for model in "ABCD"
    )
    print(f"{row['组']} | {row['单位']} | {rates}")

report.to_csv(
    out / "summary.csv",
    index=False,
    lineterminator="\n"
)

test.to_csv(
    out / "predictions.csv.gz",
    index=False
)

df[
    ["role", "label", "decision_ns", "own", "others"]
].to_csv(
    out / "components.csv.gz",
    index=False
)

print(f"\n全部核对完成，已保存 {out}")
