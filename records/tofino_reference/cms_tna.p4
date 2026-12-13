#include <core.p4>

/*
 * 根据目标芯片版本选择对应的 Tofino 原生架构头文件。
 */
#if __TARGET_TOFINO__ == 3
#include <t3na.p4>
#elif __TARGET_TOFINO__ == 2
#include <t2na.p4>
#else
#include <tna.p4>
#endif

/*
 * 复用官方 TNA 示例中的头部定义和工具定义。
 * headers.p4 中包含 Ethernet、IPv4、TCP、UDP 等头部。
 */
#include "common/headers.p4"
#include "common/util.p4"

/*
 * CMS 每一行的计数器数量。
 *
 * 当前实验：
 *   2 行
 *   每行 1024 个计数器
 *
 * 1024 = 2^10，所以后面使用 Hash 结果的低 10 位作为索引。
 * 测试宽度 65536 时，需要把 [9:0] 改成 [15:0]。
 */
const bit<32> CMS_WIDTH = 1024;


/*
 * 数据包元数据。
 *
 * TCP 和 UDP 头部的源端口、目的端口字段名称相同。
 * 解析器将端口统一保存到这里，后面的 Hash 逻辑可以共用。
 */
struct metadata_t {
    bit<16> src_port;
    bit<16> dst_port;
}


/*
 * Ingress parser。
 *
 * 解析路径：
 *
 * Ethernet
 *     ↓
 * IPv4
 *     ↓
 * TCP 或 UDP
 */
parser SwitchIngressParser(
        packet_in pkt,
        out header_t hdr,
        out metadata_t ig_md,
        out ingress_intrinsic_metadata_t ig_intr_md) {

    /*
     * Tofino 官方入口解析器。
     * 它负责处理 Tofino 的内部入口元数据。
     */
    TofinoIngressParser() tofino_parser;

    state start {
        /*
         * 先给端口元数据设置默认值。
         * 如果数据包不是 TCP 或 UDP，端口保持为 0。
         */
        ig_md.src_port = 0;
        ig_md.dst_port = 0;

        tofino_parser.apply(pkt, ig_intr_md);
        transition parse_ethernet;
    }

    state parse_ethernet {
        pkt.extract(hdr.ethernet);

        /*
         * 当前版本只继续解析 IPv4。
         * ARP、IPv6 和其他 Ethernet 类型直接结束解析。
         */
        transition select (hdr.ethernet.ether_type) {
            ETHERTYPE_IPV4 : parse_ipv4;
            default : reject;
        }
    }

    state parse_ipv4 {
        pkt.extract(hdr.ipv4);

        /*
         * 根据 IPv4 protocol 字段选择 TCP 或 UDP。
         * 其他协议不进入 CMS 统计路径。
         */
        transition select (hdr.ipv4.protocol) {
            IP_PROTOCOLS_TCP : parse_tcp;
            IP_PROTOCOLS_UDP : parse_udp;
            default : accept;
        }
    }

    state parse_tcp {
        pkt.extract(hdr.tcp);

        /*
         * 将 TCP 端口复制到统一的元数据中。
         */
        ig_md.src_port = hdr.tcp.src_port;
        ig_md.dst_port = hdr.tcp.dst_port;

        transition accept;
    }

    state parse_udp {
        pkt.extract(hdr.udp);

        /*
         * 将 UDP 端口复制到统一的元数据中。
         */
        ig_md.src_port = hdr.udp.src_port;
        ig_md.dst_port = hdr.udp.dst_port;

        transition accept;
    }
}


/*
 * Ingress deparser。
 *
 * 将解析过的有效头部重新写回数据包。
 */
control SwitchIngressDeparser(
        packet_out pkt,
        inout header_t hdr,
        in metadata_t ig_md,
        in ingress_intrinsic_metadata_for_deparser_t ig_intr_dprsr_md) {

    apply {
        pkt.emit(hdr);
    }
}


/*
 * Ingress control。
 *
 * 这里完成：
 *   1. CMS 两行 Register 的定义
 *   2. 两个 Hash 的计算
 *   3. 根据 Hash 结果得到两个索引
 *   4. 两个 RegisterAction 分别加一
 */
control SwitchIngress(
        inout header_t hdr,
        inout metadata_t ig_md,
        in ingress_intrinsic_metadata_t ig_intr_md,
        in ingress_intrinsic_metadata_from_parser_t ig_intr_prsr_md,
        inout ingress_intrinsic_metadata_for_deparser_t ig_intr_dprsr_md,
        inout ingress_intrinsic_metadata_for_tm_t ig_intr_tm_md) {

    /*
     * CMS 的两行计数器。
     *
     * Register 的模板参数含义：
     *   第一个 bit<32> 表示索引类型
     *   第二个 bit<32> 表示每个元素的存储值类型
     *
     * 每行有 CMS_WIDTH 个 32 位计数器，初始值为 0。
     */
    Register<bit<32>, bit<32>>(CMS_WIDTH, 32w0) cms_row0;
    Register<bit<32>, bit<32>>(CMS_WIDTH, 32w0) cms_row1;


    /*
     * 第一行 RegisterAction。
     *
     * execute(index0) 执行时，Tofino Stateful ALU 会：
     *   1. 读取 cms_row0[index0]
     *   2. 执行下面的 apply 函数
     *   3. 将修改后的值写回原位置
     */
    RegisterAction<bit<32>, bit<32>, bit<32>>(
        cms_row0
    ) cms_row0_action = {

        void apply(
            inout bit<32> value,
            out bit<32> old_value
        ) {
            old_value = value;
            value = value + 1;
        }
    };


    /*
     * 第二行 RegisterAction。
     */
    RegisterAction<bit<32>, bit<32>, bit<32>>(
        cms_row1
    ) cms_row1_action = {

        void apply(
            inout bit<32> value,
            out bit<32> old_value
        ) {
            old_value = value;
            value = value + 1;
        }
    };


    /*
     * 两个独立的 Hash。
     *
     * 第一行使用 CRC16。
     * 第二行使用 CRC32。
     */
    Hash<bit<16>>(HashAlgorithm_t.CRC16) cms_hash0;
    Hash<bit<16>>(HashAlgorithm_t.CRC32) cms_hash1;


    apply {
        /*
         * 只有 IPv4 TCP/UDP 数据包进入 CMS 统计。
         *
         * IPv4 头有效，并且 TCP 或 UDP 头至少有一个有效时，
         * 才执行下面的 Hash 和计数器更新。
         */
        if (hdr.ipv4.isValid() &&
            (hdr.tcp.isValid() || hdr.udp.isValid())) {

            bit<16> hash_value0;
            bit<16> hash_value1;

            /*
             * RegisterAction 的索引必须是简单的 bit 类型。
             */
            bit<32> index0;
            bit<32> index1;


            /*
             * CMS 使用五元组作为 Hash 输入：
             *
             *   源 IP
             *   目的 IP
             *   源端口
             *   目的端口
             *   IP 协议号
             */
            hash_value0 = cms_hash0.get({
                hdr.ipv4.src_addr,
                hdr.ipv4.dst_addr,
                ig_md.src_port,
                ig_md.dst_port,
                hdr.ipv4.protocol
            });

            hash_value1 = cms_hash1.get({
                hdr.ipv4.src_addr,
                hdr.ipv4.dst_addr,
                ig_md.src_port,
                ig_md.dst_port,
                hdr.ipv4.protocol
            });


            /*
             * 当前 CMS_WIDTH = 1024 = 2^10。
             *
             * 因此只取 Hash 结果的低 10 位，得到 0 到 1023
             * 范围内的寄存器索引。
             *
             * 这里使用切片，避免使用位运算后触发
             * Tofino Stateful ALU 的“索引表达式过于复杂”错误。
             */
            index0 = 32w0;
            index0[9:0] = hash_value0[9:0];

            index1 = 32w0;
            index1[9:0] = hash_value1[9:0];


            /*
             * 分别更新 CMS 的两行计数器。
             */
            cms_row0_action.execute(index0);
            cms_row1_action.execute(index1);
        }


        /*
         * 本实验暂时跳过 egress 处理。
         */
        ig_intr_tm_md.bypass_egress = 1w1;
    }
}


/*
 * 组装完整的 TNA Pipeline。
 *
 * 当前只使用 ingress 进行解析、统计和重新封装。
 * egress 使用官方空控制。
 */
Pipeline(
    SwitchIngressParser(),
    SwitchIngress(),
    SwitchIngressDeparser(),
    EmptyEgressParser(),
    EmptyEgress(),
    EmptyEgressDeparser()
) pipe;


/*
 * 声明整个 TNA 程序的入口。
 */
Switch(pipe) main;