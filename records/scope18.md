# 冻结版 V18 的评价范围核查

运行 bash scripts/run_scope18.sh。以 paper_v18 的逐流结果和原特征库为输入，复现 A 树并逐项核对。所有结果在 results/paper_v18/scope 下。没有修改模型、门槛、样本选择规则或原结果。

- scope.csv 分母为 observed，未覆盖不视为正常。all、tcp、common 是嵌套集合。B 按关联突发任一告警映射到方向流。
- A_paths.csv 统计原 A 的叶节点。small_syn 表示 SYN 标志计数 1 至 9、包数不超过 255、总帧长大于 61 字节、最大帧长不超过 1036 字节。该分支预测 SlowLoris。SYN 标志计数包含 SYN-ACK。
- B_bursts.csv 按关联突发个数分层。同一突发可在两个方向计入，仅用于诊断，不能相加还原原生突发总量。旧表未保留逐突发时间，不能证明观察时长相同。
- window.csv 保持 A 树不变，用从首个初始 SYN 至固定判决前约 30–35 秒的前缀代替完整单向流。pre_syn 和 later 分别统计首 SYN 前或判决时刻及以后还有包的流。A_prefix 与 binary_fixed 输入相同，训练样本与任务不同。固定前缀不包含提前关闭截断的处理。
- effects.csv 的 binary_fixed 和 binary_early 为无准入和容量限制的二分类投票。n4_off 与 p4_on 统一 2048 槽、4096 组双路目录、单组位图、RST 或双向 FIN 回收。按相同编号映射配对，差为开启减去关闭。平均值为映射种子 0–9 的均值。不能解释为独立采样的置信区间。
