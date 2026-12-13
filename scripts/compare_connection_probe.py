import csv
from collections import Counter
from pathlib import Path

root = Path("results/experiment3")

# 读取两次机制试跑生成的直方图。
files = {
    "benign": root / "benign_connection_probe.csv",
    "slowloris_candidate": root / "slow_connection_probe.csv",
}

# 使用此前已经核对过的观测数量。
expected = {
    ("fit", "benign"): 29337,
    ("validation", "benign"): 6440,
    ("fit", "slowloris_candidate"): 59329,
    ("validation", "slowloris_candidate"): 9916,
}

histograms = {}

for cohort, path in files.items():
    with path.open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            if row["cohort"] != cohort:
                continue

            key = (row["role"], cohort)
            value = int(row["prior_observed_long_sparse_connections"])
            samples = int(row["samples"])

            if value < 0 or samples <= 0:
                raise ValueError(f"直方图数据异常：{row}")

            histograms.setdefault(key, Counter())[value] += samples

if set(histograms) != set(expected):
    raise SystemExit("统计分组与预期不一致")

for key, count in expected.items():
    actual = sum(histograms[key].values())
    if actual != count:
        raise SystemExit(f"{key} 数量异常：{actual}/{count}")

print("四组观测样本数全部核对通过")

# 使用相同的连接数条件检查四组样本。
thresholds = [1, 2, 5, 10, 20, 50, 100]
output = root / "connection_probe_comparison.csv"
temporary = output.with_suffix(".csv.tmp")

with temporary.open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow([
        "role", "threshold",
        "benign_total", "benign_hits", "benign_hit_rate",
        "slow_total", "slow_hits", "slow_hit_rate",
        "rate_difference"
    ])

    for role in ("fit", "validation"):
        normal = histograms[role, "benign"]
        slow = histograms[role, "slowloris_candidate"]

        normal_total = sum(normal.values())
        slow_total = sum(slow.values())

        print(f"\n{role} 时间段")
        print(f"正常样本 {normal_total:,} | SlowLoris候选 {slow_total:,}")

        for threshold in thresholds:
            normal_hits = sum(
                n for value, n in normal.items()
                if value >= threshold
            )
            slow_hits = sum(
                n for value, n in slow.items()
                if value >= threshold
            )

            normal_rate = normal_hits / normal_total
            slow_rate = slow_hits / slow_total
            difference = slow_rate - normal_rate

            print(
                f"连接数≥{threshold:3d}"
                f" | 正常 {normal_hits:6,} ({normal_rate:7.2%})"
                f" | 攻击 {slow_hits:6,} ({slow_rate:7.2%})"
                f" | 差值 {difference*100:6.2f} 个百分点"
            )

            writer.writerow([
                role, threshold,
                normal_total, normal_hits, normal_rate,
                slow_total, slow_hits, slow_rate,
                difference
            ])

temporary.replace(output)
print(f"\n已保存 {output}")
