# 实验三 · 固定参数测试

运行 bash scripts/run_slot_test_v1.sh。使用先前两份 paired CSV 的 fit 部分重训单流树，先复现 validation，再读取实验一 test 段。正常与 SlowLoris 场景分别回放，每段独立清空状态，所有初始 SYN 参与竞争。背景为同一 SlowLoris 时段中源和目的均不涉及审核端点的 TCP 流，单独报告告警率，不认定为已证实正常。此测试段在实验二使用过，不能视为从未接触的外部数据。

分母限定为段内首次 SYN 无 ACK 可见且判定刻度严格早于段尾的单向 TCP 五元组。按首次申请判定，拒绝或满槽视为未报警，后续重试只参与竞争。未见起始包和临近段尾单列。按段和合计报告，合计按流计数。流槽精确匹配，不模拟流表索引开销。每流 48 B，每源 12 B 为估算。

- unlimited 为全分配且槽位不限。
- all832 为全分配 832 槽。
- gate_unlimited 为 256 项源表、门槛 2、流槽不限。
- gate768 为 256 项源表、门槛 2、768 流槽。与 all832 同为 39 KiB。
- 只检验准入策略和单流分类器，不使用依赖完整历史的扩展特征。仅适用于正常和 SlowLoris 两类可观测样本。

输出位于 results/experiment3/slot_test_v1。coverage.csv 给出覆盖范围，summary.csv 给出告警与损失，occupancy.csv 给出每段实际竞争，predictions.csv.gz 为逐流明细。避免公开上传原始地址明细。
