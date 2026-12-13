# 实验三 · Planter Type_1 分类表验证

项目根目录执行 bash scripts/run_planter_v1.sh。保留上一轮 prepare_planter_v1.py、原特征表、参考阈值和相邻目录 Planter。脚本只读 Planter 源文件，核对 SHA-256 后提取 Type_1/table_generator.py 的 generate_table 及其七个依赖函数，在临时目录生成表。上游版本 71acff576584502c45520eee3cb394f2f37e4171。没有运行上游安装脚本或 run_model。

原树按原拟合样本、特征顺序和参数重建。上游生成器接收区间编码后的同结构树。逐项验证特征编码表是恒等映射，删除四个恒为零的输入，按原顺序保留 packet_count、max_frame_bytes、duration_ns、iat_mean_us、syn_count、ack_count、fin_count。区间数 2、3、6、7、2、4、3，共 6048 个组合。自写 v1model 适配层通过 simple_switch_CLI 加载 Planter 分类映射。表容量 8192，实际加载 6048。每个字段 8 位，未优化存储，分类表需要另计资源。

Python 验证 88666 个拟合、16356 个验证、27733 个测试及背景样本。隔离 BMv2 回放 6048 个完整编码组合和 27733 个样本，输入预期字段置 254，查表未命中返回 255，逐帧比较原树分类。0 表示正常，1 表示报警。用例包含人为组合，不能合并计入检测指标。

输入为软件预编码后的特征。当前仅检验分类表，尚未验证数据面原始特征提取、区间计算、准入联动、Mininet 整体回放或 Tofino 资源。分类一致率只说明实现与原模型相符。日志见 experiment3_planter_v1.log，输出位于 results/experiment3/bmv2/planter_v1。
