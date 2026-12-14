# 物联网慢速与低量攻击检测

[**V18 实验汇总**](records/paper_v18_findings.md) · [实验索引](records/experiment_index.md) · [复现指南](records/reproduce_v18.md) · [Tofino 资源表](results/experiment3/tofino/tna_v18_DaQayr/summary.csv)

本项目面向物联网流量汇聚的边缘交换机。以 SlowLoris 为例，当交换机只能同时跟踪有限数量的 TCP 流时，利用同一来源近期的连接活动选择跟踪对象，能减少多少误报，又会漏掉多少攻击告警？

**论文采用 V18 的 p4 配置。** 在相同分类器、2,048 个流槽和 4,096 组双路目录下，开启按源准入后，正常误报从 36 条降至 10 条，减少 **72.22%**。SlowLoris 候选平均告警率从 99.705% 降至 99.570%，下降 **0.135 个百分点**。

[按源复核](records/source_audit18.md)显示，触发误报的正常源仍为同样的 3 个。两段 SlowLoris 流量中，每段 7 个可观测候选源均保留至少一次告警。

## 三种方法在共同样本上的表现

| 测试组 | 共同流数 / 原流数 | 覆盖率 | A 单流决策树 | B 简化 HorusEye | V18 |
|---|---:|---:|---:|---:|---:|
| 正常误报率 | 3,438 / 32,565 | 10.56% | 84.061% | 53.316% | **0.291%** |
| 背景候选告警率 | 779 / 7,602 | 10.25% | 76.893% | 74.069% | **1.540%** |
| SlowLoris 候选告警率 | 23,516 / 24,015 | 97.92% | 100.000% | 96.721% | **99.570%** |

三者沿用相同测试时段，按方向五元组取交集。V18 需要观测到初始 SYN，未覆盖的流不计入分母，准入被拒的可观测流计为未告警。B 将任一关联突发的告警映射到对应流。背景候选未逐流确认为正常。

**读表时请注意样本选择。** A 在全量正常流上的误报率为 11.14%。共同子集仅占正常流的 10.56%，却集中了 A 的 79.64% 误报。三方训练任务和观察时长也有差异。评估准入机制本身请看下表中的 n4 与 p4。

[三方对比图](results/paper_v18/three_way.png) · [逐流汇总](results/paper_v18/three_way.csv) · [分母与覆盖率](results/paper_v18/coverage.csv) · [全量和子集](results/paper_v18/scope/scope.csv) · [混淆矩阵](results/paper_v18/matrices.png)

## 有限状态下的检测与资源开销

V18 按源更新计数，以双路目录定位流，用位图管理空闲槽。观测到 RST 或双向 FIN 后可提前回收状态。下表固定 2,048 个流槽和相同回收策略。三项存储上限取自 [V17 packed 编译结果](results/experiment3/tofino/tna_v17_ZYuKiM/summary.csv)，依次为 54、8、26 个单元。

| 配置 | 准入 | 目录组数 | SRAM / TCAM / MapRAM | 正常误报 | 背景告警 | SlowLoris 告警率 |
|---|---|---:|---:|---:|---:|---:|
| [n4](p4/tofino/v18/n4.p4) | 关闭 | 4,096 | 46 / 8 / 22 | 36 | 19 | 99.705% |
| [n8](p4/tofino/v18/n8.p4) | 关闭 | 8,192 | 48 / 8 / 24 | 36 | 19 | 99.881% |
| [p4](p4/tofino/v18/p4.p4) | 开启 | 4,096 | 54 / 8 / 26 | 10 | 12 | 99.570% |

- **固定目录**，p4 比 n4 多用 8 个 SRAM 和 4 个 MapRAM 单元。对照见[准入消融](results/paper_v18/scope/effects.csv)。
- **相同预算上限**，p4 与扩大目录的 n8 相比，少 26 条正常误报和 7 条背景告警，候选告警率低 0.312 个百分点。n16 用了 28 个 MapRAM 单元，超出上限。差值按未舍入数据计算。

[各配置告警率](results/experiment3/budget_v18/rates.csv) · [逐次回放](results/experiment3/budget_v18/per_seed.csv) · [分级资源](results/experiment3/tofino/tna_v18_DaQayr/p4_stages.csv)

## 实验与代码导航

| 阶段 | 研究内容 | 入口 |
|---|---|---|
| 实验一 | 时间切分、单向流提取和标签审核 | [切分表](records/pcap_time_split_draft.csv) · [审核统计](results/scenario_flow_features/all/sample_counts_reviewed.csv) |
| 实验二 | 单流分类与双特征突发检测 | [基线 A](records/experiment2_baseline_a_review.md) · [基线 B](records/experiment2_horuseye_two_feature_review.md) |
| 实验三 | 状态分配、资源预算和准入消融 | [Python 回放](scripts/replay_tna_v18.py) · [TNA 实现](p4/tofino/v18/p4.p4) · [配置说明](records/tna_v18.md) |
| 功能验证 | V19 按外部调度串行检查目录与位图 | [BMv2 实现](p4/bmv2/serial_v19.p4) · [验证范围](records/serial_v19.md) |

告警率来自离线回放，取相同流量的 10 次编号映射均值。测试集在开发期多次使用，结果属于探索性比较。Tofino 资源来自编译器报告。V19 未运行联合分类器，尚未验证硬件吞吐量或并发正确性。

## 快速复核

在仓库根目录使用 Python 3.10 或以上版本执行以下命令。只读取已提交的结果，无需原始 PCAP、Docker 或 P4 编译器。

```bash
python3 scripts/check_release18.py
```

[从已有轨迹重新回放、从原始数据重建和编译步骤](records/reproduce_v18.md)
