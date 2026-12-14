# 提前回收与重新评分

运行 python -u scripts/close_score_v15.py。沿用 V15 的精确键，隔离目录冲突。固定树，逐条复核 27733 条原特征及固定预测。在原截止点和关闭事件中取先到者，先计入当前正向包再判定。只评价首次申请。未校验 TCP 序号和连接代次。结果为离线敏感性分析。

fifo 仅查队首，pool 模拟任意空闲槽可复用的理想分配器。capacity_denied 包括队首占用，segment_busy_head_with_free 为全段事件统计，不可按组累加。vote_added 与 vote_lost 只在同一准入集合内比较关闭时预测与原预测。结果见 results/experiment3/score_v15_*/scores.csv。未核算空槽管理资源，不能推导硬件节省。
