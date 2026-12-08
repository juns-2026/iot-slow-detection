# IoT 网关慢速与低量攻击检测

## 实验一：数据准备

使用 CICIoT2023 的六份原始 PCAP，按时间段切分训练集和测试集。
在每个时间段内，按源 IP、源端口、目的 IP、目的端口和协议聚合单向流。
类别取自抓包场景；样本数表示该场景提取出的单向流数。

共得到 2,745,591 条样本，其中训练集 2,192,693 条，测试集 552,898 条。
各场景的训练和测试样本数见 results/scenario_flow_features/all/sample_counts.csv。

## 数据与复现

数据来源：https://www.unb.ca/cic/datasets/iotdataset-2023.html

以下路径均以仓库根目录为起点。运行环境需要 Python、Scapy、dpkt 1.9.8、
pandas、NumPy、scikit-learn 和 tshark。

1. 将 BenignTraffic.pcap、DictionaryBruteForce.pcap、Recon-PortScan.pcap、
   DDoS-SlowLoris.pcap、DDoS-SYN_Flood.pcap 和 DDoS-UDP_Flood.pcap
   放入 data/cic_iot_2023/raw/pcap/。
2. 运行 `python scripts/extract_scenario_flows.py --all`。
   脚本读取 records/pcap_time_split_draft.csv，生成逐流数据库和六类样本数统计表。
3. 将官方带标签的 Merged01.csv 至 Merged05.csv 放入
   data/cic_iot_2023/raw/csv_merged/，运行 `python scripts/check_official_iat.py`
   可复现官方 CSV 的 IAT 单特征检查。前三份训练，后两份测试。

## 结果与核对记录

| 内容 | 仓库路径 |
|---|---|
| 六类样本数统计表 | results/scenario_flow_features/all/sample_counts.csv |
| 训练、测试时间段及帧数 | records/pcap_time_split_draft.csv |
| 特征名称、含义及数据面计算方法 | records/flow_feature_guide.md |
| 官方 CSV 的 IAT 单特征结果 | records/official_iat_only_check_v2.txt |
| 原始抓包与数据库的帧长、TCP 标志计数抽查 | records/tcp_feature_spotcheck.txt |
