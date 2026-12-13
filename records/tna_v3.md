# 实验三 · TNA v3 槽内统计与固定表分类

在根目录运行 `bash scripts/run_tna_v3.sh`。读取本地 v2 的 tna_v2_stZTFR/encoded_us/pipe/context.json、编码源码、Planter entries.txt 和 slot_test_v1/predictions.csv.gz。三个变体独立编译，运行目录独立。每项超时 300 秒。summary.csv 中仅 PASS 且有资源报告的行能用于讨论编译资源。

1. fixed_us 在 v2 编码基础上嵌入 6048 个分类组合，接收预先统计的特征。
2. stats 拆成 7 个 768 项寄存器，存储两个 32 位微秒时间和五个 16 位统计量。仅状态载荷 13824 字节，未计标签、分配器和芯片分配粒度。
3. stats_fixed 联合槽内更新、特征编码和固定表。若独立项通过且联合项失败，保留联合失败日志。

仅用于隔离测试。外部保证 flow_slot 已分配且未被回收。op=0 输入 TCP 基础头、线长和微秒时间低 32 位，partial=1 初始化并计入首包，后续为 0。op=1 在槽复用前读状态。时长按无符号模差计算，限制在 35 秒内，包数 1 到 65535。没有实现按源准入、FIFO、标签校验及自主到期。不能复用 BMv2 的纳秒输入。

verify.txt 是对 v2 编译上下文和外部 Planter 表的 Python 检查。SYN 条件被转为 gateway，离线采用原源码掩码。默认分箱依照源码。对齐目标为 unlimited，非实际 768 槽下的最终告警。此检查未执行芯片程序。各项编译资源不可简单相加。
