# 实验三 · 按源准入与槽位容量

在项目根目录运行 `python scripts/plot_gate_capacity_v13.py`。输入为 results/experiment3/tofino 下 V10 MxxWo9、V11 A9IAtR、V12 TMg7gA、V13 LYYjE3 的编译上下文、资源文件和后两轮的 capacity.csv，输出至 [结果目录](../results/experiment3/gate_capacity_v13/)。

- capacity.pdf 与 capacity.png 为同一张图。固定 8192 项目录，比较开关按源准入。A 图线条接近重合，阴影为十次编号置换范围。B 图正常组为误报率，背景组为候选告警率。C 图为编译器分配单元。
- per_seed.csv 中 -1 为原始编号，0 至 9 仅置换流编号。summary.csv 中原始编号告警数单列，百分比和损失均为置换结果。分母仅含满足观测条件的样本。未获得槽位的样本仍在分母中。损失按首次请求判断，分类器漏告警另列。
- table_details.csv 中容量与静态表项来自 context.json，不能推断运行时装表数。match_stage_ids 为编译上下文中匹配表出现的非负阶段编号，含编译器生成表，不能当作时延。
- 1536 和 2048 槽在现有负载下无满槽告警损失。开启准入减少正常误报，增加编译资源，未观察到节省存储单元。复用同一测试集探索参数，编号置换不代表独立流量。BMv2 既有回放仅对应此前配置，未在 Tofino 实机验证。
