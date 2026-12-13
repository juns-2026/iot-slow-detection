# 实验三 · BMv2 源计数器验证

从项目根目录运行 bash scripts/run_counter_v1.sh。复用 scripts/replay_slots.py 及 results/experiment3/slot_test_v1 下的 slot_test_events.csv.gz 和 occupancy.csv。只在虚拟机内使用。普通用户生成向量和编译，sudo unshare --net 在临时网络命名空间内运行系统 Python、两对 veth 和 simple_switch，不连接外部接口。四个用例各启动独立交换机，结束时清理。测试向量含地址，不建议上传。运行日志见 records/experiment3_counter_v1.log。

事件帧携带序号、源 IPv4 和原始时间除以 10 秒向下取整的周期。发送端将预期输出字段置零。P4 计算 CRC32 低 8 位、读写 256 项 96 位寄存器，跨周期右移、换源重置，饱和递增后判断计数是否至少为 2。每个真实申请都更新计数，含重复申请。返回标志仅表示门槛满足，不表示分配成功或检测告警。逐条回读，缺包或不一致立即停止，避免重发造成重复计数。

|用例|事件|Python 计数达到门槛|
|---|---:|---:|
|0 边界与替换|8|3|
|1 正常|4887|2879|
|2 SlowLoris 第一段|24071|23727|
|3 SlowLoris 第二段|1648|1458|

仅当四个用例均 PASS 才能报告 BMv2 的事件级寄存器结果一致。这里采用实验帧和外部周期输入。原生 TCP 解析、时间生成、详细流槽、Planter 分类和 Mininet 整体回放未在本测试中验证。
