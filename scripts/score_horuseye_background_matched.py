import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path

import pandas as pd

data = Path("results/scenario_flow_features/all/BenignTraffic.sqlite").resolve()
with closing(sqlite3.connect(data.as_uri() + "?mode=ro", uri=True)) as db:
    normal_services = {
        (src, dst, port, {"TCP": 6, "UDP": 17}[proto])
        for src, dst, port, proto in db.execute("""
            SELECT DISTINCT src_ip, dst_ip, dst_port, protocol
            FROM flows WHERE split = 'train'
        """)
    }

# 沿用 SlowLoris 的突发归属核查，在输出时额外累计有正常记录支持的子组。
audit = Path("scripts/audit_horuseye_slowloris_unassigned.py").resolve()
source = audit.read_text(encoding="utf-8")
marker = "        emit(direction, packets, size, group)"
old_dir = 'Path("results/horuseye/slowloris_membership_audit")'
out = Path("results/horuseye/slowloris_background_matched")
if source.count(marker) != 1 or source.count(old_dir) != 1:
    raise SystemExit("归属核查脚本与预期版本不同")

extra = """        if group == "outside_reviewed_sender_and_target":
            if ((src, dst, dport, proto) in normal_services
                    or (dst, src, sport, proto) in normal_services):
                matched[proto, packets, size] += 1
"""
matched = Counter()
scope = {
    "__file__": str(audit), "__name__": "__main__",
    "normal_services": normal_services, "matched": matched,
}
updated = source.replace(old_dir, f"Path({str(out)!r})")
updated = updated.replace(marker, extra + marker)
exec(compile(updated, str(audit), "exec"), scope)

# 复用原 B 线的训练代码和阈值配置。
scorer = Path("scripts/score_horuseye_two_feature.py").resolve()
source = scorer.read_text(encoding="utf-8")
marker = "scored, alarms, unassigned = Counter(), Counter(), Counter()"
if source.count(marker) != 1:
    raise SystemExit("B 线评分脚本的训练入口与预期不同")

model_scope = {"__file__": str(scorer), "__name__": "__main__"}
training_code = source.split(marker, 1)[0]
exec(compile(training_code, str(scorer), "exec"), model_scope)
models = model_scope["models"]
features = model_scope["features"]

# 重现原候选分数，确认这次重建的模型可用于对照。
candidate_count = candidate_alarms = 0
for segment in (3, 4):
    table = pd.read_csv(out / f"segment_{segment:02d}.csv")
    candidates = table.loc[table["label"].eq("candidate")]
    for protocol, rows in candidates.groupby("protocol"):
        predicted = models[protocol].predict(rows[features].to_numpy())
        candidate_count += len(rows)
        candidate_alarms += int((predicted == -1).sum())

if (candidate_count, candidate_alarms) != (51863, 45432):
    raise SystemExit("B 线原候选告警数未复现")

total = sum(matched.values())
alarms = 0
for protocol, model in models.items():
    rows = [(packets, size, count)
            for (proto, packets, size), count in matched.items()
            if proto == protocol]
    if rows:
        table = pd.DataFrame(rows, columns=[*features, "count"])
        flagged = model.predict(table[features].to_numpy()) == -1
        alarms += int(table.loc[flagged, "count"].sum())

rate = alarms / total if total else None
path = out / "background_scores.csv"
pd.DataFrame(
    [("also_seen_in_normal_train", total, alarms, rate)],
    columns=["cohort", "bursts", "alarmed", "alarm_rate"],
).to_csv(path, index=False, lineterminator="\n")

rate_text = f"{rate:.2%}" if rate is not None else "无匹配样本"
print("B 线原候选告警数复现通过：45,432 / 51,863")
print(f"正常通信记录匹配子组 | 告警 {alarms:,}/{total:,} | {rate_text}")
print(f"已保存 {path}")
