# V18 复核与复现指南

[项目首页](../README.md) · [主结果](paper_v18_findings.md) · [实验索引](experiment_index.md)

所有命令从仓库根目录运行。建议在新克隆中重放，避免同名输出替换本地实验记录。默认配置是 `p4`、`both`、种子 0–9，原序种子 −1 只作诊断。

## 1. 核对提交结果

仅需 Python 3.10 或更高版本。此步骤不写文件。核对原清单、三方口径、混淆矩阵总量、回放均值与资源上限。

```bash
python3 scripts/check_release18.py
```

## 2. 从已保存轨迹重放

无需 PCAP 和交换机。输入为 [V15 事件](../results/experiment3/close_v15_e5l8zikv)、[固定模型投票](../results/experiment3/score_v15_7d0kkzo9) 及 [V15.1 位图参照](../results/experiment3/slot_bitmap_v151)。目录后缀是原运行编号，脚本按此定位。

```bash
set -e
python3 scripts/replay_tna_v161.py
python3 -u scripts/replay_tna_v18.py
python3 scripts/vectors_v19.py
python3 scripts/check_release18.py
```

预期核对 30,606 个申请事件和 396 行回放记录。V19 生成 258,056 条操作向量，含 4,165 条合成边界操作。只生成向量不会运行交换机。

有 pandas 时，执行 `python3 scripts/freeze18.py`，按首个 SYN 关联 27,733 条可观测流并检查每个种子。安装 NumPy、pandas、Matplotlib 和 Noto Sans CJK 后，可运行 `python3 scripts/verify_plot18.py` 重画两张图。字体路径在脚本中指定。

## 3. 从原始数据复算三方对照

需要 [实验一所列原始数据与工具](data_preparation.md)、scikit-learn、Matplotlib 及 HorusEye v1.0.1。基线 B 的脚本约定上游目录为 `/home/p4/experiments/HorusEye-v1.0.1/pcap_process`。本步骤复用已存 V15 轨迹、投票及实验三前缀结果，重新生成 A、B 和共同样本表。

```bash
set -e
python3 scripts/extract_scenario_flows.py --all
python3 scripts/build_reviewed_flows.py
python3 scripts/build_source_history.py
```

若已有原实验的 `results/horuseye/batch/` 突发表，可直接执行下方最后两条命令。否则还需在 `results/horuseye/pilot/` 准备原实验的 benign_train_10s.pcap、benign_test_10s.pcap 和 slowloris_test_10s.pcap。原始抓包、试跑切片和 SQLite 数据库未随仓库发布。

```bash
set -e
python3 scripts/horuseye_pilot_bursts.py
python3 scripts/extract_horuseye_bursts_batch.py --all
bash scripts/run_paper18.sh
bash scripts/run_scope18.sh
```

[三方对齐规则](paper_v18.md) · [分层核查](scope18.md) · [V15 事件提取](close_audit_v15.md) · [重新评分](close_score_v15.md)

## 4. 数据面验证

- **Tofino** 使用已配置的 p4studio-build 容器，容器内需有 /root/setup-open-p4studio.bash 和 bf-p4c。启动容器后运行 `bash scripts/run_tna_v18.sh`。原编译器为 1.2.5.17。[编译结果](../results/experiment3/tofino/tna_v18_DaQayr/summary.csv)按流水级累加资源单元。n16 编译成功但 MapRAM 超预算。
- **BMv2** 在具备 p4c-bm2-ss、simple_switch、Linux 网络命名空间及 sudo 权限的环境运行 `bash scripts/run_serial_v19.sh`。本次原实验终端记录四组均通过。仓库提供向量生成器、校验程序和[原始运行日志](experiment3_serial_v19.log)。
- **结论边界** V18 的告警来自离线模拟。V19 依赖外部串行调度，只检查状态操作。上述实验尚未验证完整并发检测、硬件吞吐或线上误报率。

## 5. 核对归档材料

以下命令分别检查虚拟机归档时的 271 份源码与配置、已归档的 V18 编译上下文、固定配置下的逐源变化。最后一步需要 pandas，会重新生成分源汇总表。虚拟机清单不包含后来新增的文档核查脚本。

```bash
sha256sum -c records/vm_source_sha256.txt
python3 scripts/build_tna_v18.py results/experiment3/tofino/tna_v18_DaQayr
python3 scripts/source_audit18.py
```
