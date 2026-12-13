from pathlib import Path

import numpy as np

path = Path("scripts/run_experiment3_calibrated.py").resolve()
source = path.read_text(encoding="utf-8")

# 复用上一轮的拟合与校准数据入口，跳过测试集加载和后续评分。
marker = "results = []"
if source.count(marker) != 1:
    raise SystemExit("原校准脚本与预期版本不符")
setup = source.split(marker, 1)[0]

old_load = '    x_test, y_test = load(db, "test")\n'
old_check = """if (len(x_fit), int((y_fit == normal).sum()), len(x_cal), len(x_test)) != (
    1538535, 145117, 31665, 477927
):"""
new_check = """if (len(x_fit), int((y_fit == normal).sum()), len(x_cal)) != (
    1538535, 145117, 31665
):"""
if setup.count(old_load) != 1 or setup.count(old_check) != 1:
    raise SystemExit("测试读取位置或样本核对语句与预期不符")
setup = setup.replace(old_load, "").replace(old_check, new_check)

scope = {"__file__": str(path), "__name__": "__main__"}
exec(compile(setup, str(path), "exec"), scope)

x_fit, y_fit = scope["x_fit"], scope["y_fit"]
x_cal = scope["x_cal"]
normal = scope["normal"]
tree_type = scope["DecisionTreeClassifier"]
width = len(scope["original_features"])
total = len(x_cal)
budget = total // 10
print(f"正常校准集 {total:,} 条 | 10% 上限允许至多 {budget:,} 次误报")

reachable = []
for name, columns in (
    ("original_features", width),
    ("plus_source_history", width + len(scope["history"])),
):
    tree = tree_type(max_depth=5, class_weight="balanced", random_state=42)
    tree.fit(x_fit[:, :columns], y_fit)
    normal_col = list(tree.classes_).index(normal)
    scores = 1.0 - tree.predict_proba(x_cal[:, :columns])[:, normal_col]

    # 同分样本只能整组跨过阈值。按分数从高到低累加得到所有可达误报数。
    values, sizes = np.unique(scores, return_counts=True)
    cumulative = np.r_[0, np.cumsum(sizes[::-1])]
    reachable.append(set(cumulative.tolist()))

    threshold = np.sort(scores)[total - budget - 1]
    above = int((scores > threshold).sum())
    tied = int((scores == threshold).sum())
    including_ties = above + tied
    print(f"\n{name} | 不同分数 {len(values)} 个 | 原阈值 {threshold:.9f}")
    print(f"  排除同分组：{above:,}/{total:,} = {above/total:.2%}")
    print(f"  阈值上同分：{tied:,} 条")
    print(f"  纳入同分组：{including_ties:,}/{total:,} = {including_ties/total:.2%}")
    print("  可达校准误报率：" + ", ".join(
        f"{int(n):,}（{n/total:.2%}）" for n in cumulative
    ))

common = sorted(n for n in reachable[0] & reachable[1] if n <= budget)
print("\n10% 以内的共同工作点：" + ", ".join(
    f"{n:,}（{n/total:.2%}）" for n in common
))
print(f"最高共同工作点：{common[-1]:,}/{total:,} = {common[-1]/total:.2%}")
