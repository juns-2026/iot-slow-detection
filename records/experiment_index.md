# 实验索引

## 论文版本与补充实验

先看 [V18 汇总与两张图](paper_v18_findings.md)。[冻结规则](paper_v18.md)和[评估口径](scope18.md)说明了测试时段、共同样本及未覆盖流的处理。[复现指南](reproduce_v18.md)列出数据与环境要求。

| 阶段 | 要核查的问题 | 说明及证据 |
|---|---|---|
| 实验一 | 哪些流进入评估 | [标签与特征](flow_feature_guide.md) · [审核计数](../results/scenario_flow_features/all/sample_counts_reviewed.csv) |
| 实验二 | 两条基线如何判定告警 | [决策树](experiment2_baseline_a_review.md) · [双特征突发模型](experiment2_horuseye_two_feature_review.md) |
| V14 | 目录映射是否影响告警 | [目录对照](tna_v14.md) · [双路实现](tna_v14u.md) |
| V15 | 连接提前结束后能否回收 | [占用核查](close_audit_v15.md) · [重新评分](close_score_v15.md) · [空闲槽对照](../results/experiment3/slot_bitmap_v151/summary.csv) |
| V15.1–15.4 | 位图与目录如何联合回放 | [位图](tna_v151.md) · [串行操作](tna_v154.md) |
| V16.1 | 压缩源计数后的资源变化 | [边界核查](tna_v161.md) · [编译表](../results/experiment3/tofino/tna_v161_tSA7O0/summary.csv) |
| V17 | 预算上限如何确定 | [联合编译](tna_v17.md) · [资源表](../results/experiment3/tofino/tna_v17_ZYuKiM/summary.csv) |
| **V18** | 同一预算下误报与候选告警如何变化 | [配置](tna_v18.md) · [告警率](../results/experiment3/budget_v18/rates.csv) · [资源](../results/experiment3/tofino/tna_v18_DaQayr/summary.csv) |
| V19 | 目录与位图操作是否与参考向量一致 | [范围与限制](serial_v19.md) · [验证脚本](../scripts/check_serial_v19.py) |

## 历史探索记录

以下按原实验顺序保留。各阶段的分类任务、容量和计分单位有变化，论文主结果以顶部 V18 汇总为准。

## 实验二补测：SlowLoris 突发归属与同场景背景

- [B 线未归属突发分组](../results/horuseye/slowloris_membership_audit/summary.csv)与[分组评分](../results/horuseye/slowloris_membership_audit/scores_by_membership.csv)。候选发送方向告警率 87.60%，纳入已审核连接的纯反向突发后为 67.68%。两组均按突发计分。
- [A 线同场景背景评分](../results/baseline_a/slowloris_background_scores.csv)。宽口径 709/7,602，正常记录支持子组 6/172，按单向流计分。
- [B 线正常记录支持子组评分](../results/horuseye/slowloris_background_matched/background_scores.csv)及[运行日志](horuseye_slowloris_background_matched.log)。宽口径 5,074/25,592，正常记录支持子组 109/368，按双向突发计分。

## 实验三 · 同场景背景补测

### 实验配置

正常流量与 SlowLoris 二分类，使用深度上限为5的决策树。
单流模型与增加同源长期低活跃连接数的模型使用相同观测时刻。

### 逐流结果

| 评估组 | 样本数 | 单流告警 | 加入按源特征告警 |
|---|---:|---:|---:|
| 独立正常验证集 | 6440 | 36 | 32 |
| SlowLoris内部验证集 | 9916 | 9885 | 9908 |
| 同场景背景候选 | 779 | 19 | 18 |
| 正常记录支持子组 | 3 | 0 | 0 |

### 按源与判定时刻合并

| 评估组 | 观测次数 | 单流告警 | 加入按源特征告警 |
|---|---:|---:|---:|
| 正常验证集 | 2308 | 36 | 32 |
| SlowLoris内部验证集 | 746 | 738 | 743 |
| 同场景背景候选 | 554 | 14 | 13 |

### 局限

背景候选7602条，其中TCP为1775条，最终可观测779条。
正常记录支持子组仅3条可观测，样本量不足。
同场景背景候选的告警率作为辅助指标。
当前结果尚未验证有限状态资源和硬件实现。

### 文件

- [补测脚本](../scripts/paired_background.py)
- [运行日志](experiment3_paired_background.log)
- [内部验证结果](../results/experiment3/background_v1/validation.csv)
- [逐源统计](../results/experiment3/background_v1/validation_sources.csv)
- [背景补测结果](../results/experiment3/background_v1/background.csv)
- [按源复核记录](experiment3_source_tick.md)


## 实验三 · TCP 状态申请回放

- [内部验证、容量曲线与逻辑存储估算](slot_replay.md)

- [实验三 · 源表容量与哈希取位敏感性](source_budget_v1.md)

- [实验三 · 固定参数测试](slot_test_v1.md) · [结果](../results/experiment3/slot_test_v1/summary.csv)

- [实验三 · 正式测试容量扫描、等预算对照与满槽损失](test_capacity_v1.md)

- [实验三 · BMv2 源计数器逐事件验证](counter_v1.md)

- [实验三 · BMv2 768 槽分配器逐事件验证](slot_fifo_v1.md)

- [实验三 · BMv2 Planter 分类表验证](planter_v1.md)

- [实验三 · BMv2 计数、槽位与分类联动](joint_v1.md)

- [实验三 · Mininet 逐包基础头回放](packet_v1.md)


### 实验三 · TNA v1 编译核查

[实验范围与复现命令](tna_v1.md) · 各次结果见 `results/experiment3/tofino/tna_v1_*/summary.csv`。


### 实验三 · TNA v2

[分箱与目录编译](tna_v2.md) · 结果见 `results/experiment3/tofino/tna_v2_*/summary.csv`。


### 实验三 · TNA v3

[槽内统计与固定表分类](tna_v3.md) · 结果见 `results/experiment3/tofino/tna_v3_*/summary.csv`。


### 实验三 · TNA v4

[入口检查与分阶段计算](tna_v4.md) · 结果见 `results/experiment3/tofino/tna_v4_*/summary.csv`。


### 实验三 · TNA v5

[动态表与固定表诊断](tna_v5.md) · 结果见 `results/experiment3/tofino/tna_v5_*/summary.csv`。


### 实验三 · TNA v6

[按源计数两事件实验](tna_v6.md) · 结果见 `results/experiment3/tofino/tna_v6_*/summary.csv`。


### 实验三 · TNA v7

[按源准入与槽分配](tna_v7.md) · 结果见 `results/experiment3/tofino/tna_v7_*/summary.csv`。


### 实验三 · TNA v8

[到期差值与槽位决策表](tna_v8.md) · 结果见 `results/experiment3/tofino/tna_v8_*/summary.csv`。


### 实验三 · TNA v9

[辅助目录容量与编号敏感性](tna_v9.md) · 结果见 `results/experiment3/tofino/tna_v9_*/summary.csv`。


### 实验三 · TNA v10

[五档目录联合对照](tna_v10.md) · 结果见 `results/experiment3/tofino/tna_v10_*/summary.csv`。


### 实验三 · TNA v11

[固定 768 流槽的按源准入消融](tna_v11.md) · 结果见 `results/experiment3/tofino/tna_v11_*/summary.csv`。


### 实验三 · TNA v12

[8192 目录下的槽数与准入对照](tna_v12.md) · 结果见 `results/experiment3/tofino/tna_v12_*/summary.csv`。


### 实验三 · TNA v13

[流槽扩至 1536 和 2048](tna_v13.md) · 结果见 `results/experiment3/tofino/tna_v13_*/summary.csv`。


### 实验三 · 固定目录下的容量对照

[五档容量图、数据与复现说明](gate_capacity_v13.md)


### 实验三 · TNA v14

[固定 1536 槽的双路目录与扩容对照](tna_v14.md) · 结果见 `results/experiment3/tofino/tna_v14_*/summary.csv`。


### 实验三 · TNA v14r

[双路目录寄存器访问重试](tna_v14r.md) · 结果见 `results/experiment3/tofino/tna_v14r_*/summary.csv`。


### 实验三 · TNA v14i

[显式初始化复核](tna_v14i.md) · 结果见 `results/experiment3/tofino/tna_v14i_*/summary.csv`。


### 实验三 · V15 关闭事件核查

[方法说明](close_audit_v15.md) · 结果见 results/experiment3/close_v15_*/summary.csv


### 实验三 · TNA v14t

[显式表读写复核](tna_v14t.md) · 结果见 `results/experiment3/tofino/tna_v14t_*/summary.csv`。

### 实验三 · [提前回收与重新评分](close_score_v15.md)


### 实验三 · TNA v14u

[双路目录显式读写表项](tna_v14u.md) · 结果见 `results/experiment3/tofino/tna_v14u_*/summary.csv`。


### 实验三 · TNA v151

[单组位图与双路默认值检查](tna_v151.md) · 结果见 `results/experiment3/tofino/tna_v151_*/summary.csv`。


### 实验三 · TNA v152

[单组位图槽号分步编码](tna_v152.md) · 结果见 `results/experiment3/tofino/tna_v152_*/summary.csv`。


### 实验三 · TNA v153

[位图掩码初始化与命中保护](tna_v153.md) · 结果见 `results/experiment3/tofino/tna_v153_*/summary.csv`。


### 实验三 · TNA v154

[双路目录与位图串行联编](tna_v154.md) · 结果见 `results/experiment3/tofino/tna_v154_*/summary.csv`。


### 实验三 · TNA v16

[源计数器压缩对照](tna_v16.md) · 结果见 `results/experiment3/tofino/tna_v16_*/summary.csv`。


### 实验三 · TNA v161

[源计数器压缩对照（门槛查表）](tna_v161.md) · 结果见 `results/experiment3/tofino/tna_v161_*/summary.csv`。


### 实验三 · TNA v17

[位图、目录、源计数及分类器联合编译](tna_v17.md) · 结果见 `results/experiment3/tofino/tna_v17_*/summary.csv`。


### 实验三 · TNA v18

[三项存储预算对照](tna_v18.md) · 结果见 `results/experiment3/tofino/tna_v18_*/summary.csv`。

- [实验三 · BMv2 2048 槽位图与目录串行回放](serial_v19.md)

- [论文冻结版本、混淆矩阵与共同样本对照](paper_v18.md)

- [冻结 V18 的样本覆盖、观察时间与准入消融](scope18.md)

## 补充核查与原始日志

- [V15 占用](experiment3_close_audit_v15.log) · [重新评分](experiment3_close_score_v15.log) · [联合回放](experiment3_joint_close_v15.log) · [汇总](../results/experiment3/joint_close_v15/summary.csv)
- [位图回放](experiment3_slot_bitmap_v151.log) · [串行核查](../results/experiment3/serial_v154/checked.csv) · [V19 实际回放日志](experiment3_serial_v19.log)
- [分源核查](source_audit18.md) · [虚拟机 271 项文件校验值](vm_source_sha256.txt)
