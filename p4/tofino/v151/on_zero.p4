#include <core.p4>
#include <tna.p4>
struct empty_header_t {}
struct empty_metadata_t {}
#include "util.p4"
// Private test frames only. Epoch is floor(original timestamp / 10 seconds).
header eth_t { bit<48> dst; bit<48> src; bit<16> kind; }
header event_t {
    bit<32> seq; bit<32> addr; bit<32> epoch;
    bit<16> fid; bit<32> tick; bit<8> partial;
    bit<8> op; bit<16> pk; bit<16> mx; bit<32> reserved_hi; bit<32> elapsed_us;
    bit<16> sy; bit<16> ak; bit<16> fn;
    bit<8> slot; bit<16> count; bit<8> result; bit<16> flow_slot; bit<32> until_tick;
    bit<8> packets; bit<8> maximum; bit<8> duration; bit<8> iat;
    bit<8> syn; bit<8> ack; bit<8> fin; bit<8> prediction; bit<8> alarm;
}
// Capture envelope, followed by the IPv4 and TCP base headers on data frames.
header stamp_t { bit<64> now; bit<16> wire; }
header ipbase_t { bit<72> prefix; bit<8> proto; bit<16> checksum; bit<32> src; bit<32> dst; }
header tcpbase_t { bit<16> sport; bit<16> dport; bit<72> middle; bit<8> flags; bit<48> tail; }
struct headers_t { eth_t eth; event_t ev; stamp_t stamp; ipbase_t ip; tcpbase_t tcp; }
struct meta_t { bit<1> initialized; }
parser Parse(packet_in pkt, out headers_t h, out meta_t m, out ingress_intrinsic_metadata_t ig) {
    TofinoIngressParser() native_parser;
    state start { m.initialized=0; native_parser.apply(pkt,ig); transition ethernet; }
    state ethernet {
        pkt.extract(h.eth);
        transition select(h.eth.kind) { 16w0x88b5: read_event; default: accept; }
    }
    state read_event {
        pkt.extract(h.ev);
        transition select(h.ev.op) {
            2: valid_fid;
            3: valid_fid;
            default: check_slot;
        }
    }

    state valid_fid {
        transition select(h.ev.fid[15:15],h.ev.op) {
            (0,2): valid_event;
            (0,3): check_result;
            default: accept;
        }
    }
    state check_result {
        transition select(h.ev.result) {
            0: commit_slot;
            1: valid_event;
            2: valid_event;
            3: valid_event;
            4: valid_event;
            default: accept;
        }
    }
    state commit_slot {
        transition select(h.ev.flow_slot) {
            16w0 &&& 16w64512: valid_event;
            16w1024 &&& 16w65024: valid_event;
            default: accept;
        }
    }
    state check_slot {
        transition select(h.ev.flow_slot) {
            16w0 &&& 16w64512: valid_slot;
            16w1024 &&& 16w65024: valid_slot;
            default: accept;
        }
    }
    state valid_slot {
        transition select(h.ev.op) {
            0: read_data;
            1: valid_event;
            default: accept;
        }
    }
    state valid_event {
        m.initialized=1;
        transition accept;
    }
    state read_data {
        pkt.extract(h.stamp);
        pkt.extract(h.ip);
        pkt.extract(h.tcp);
        transition valid_event;
    }
}

control Classify(inout headers_t h, inout meta_t m, in ingress_intrinsic_metadata_t ig,
    in ingress_intrinsic_metadata_from_parser_t fp,
    inout ingress_intrinsic_metadata_for_deparser_t dp,
    inout ingress_intrinsic_metadata_for_tm_t tm) {



    bit<16> dir_index; bit<1> same_id;
    bit<16> head_idx; bit<16> old_slot;
    bit<32> old_until; bit<32> busy_until;
    bit<32> dir_diff; bit<32> slot_diff;
    bit<32> proposed; bit<1> wr_a; bit<1> wr_b;
    bit<16> word_a; bit<16> word_b;
    bit<32> end_a; bit<32> end_b;
    bit<32> diff_a; bit<32> diff_b;
    bit<1> match_a; bit<1> match_b;

    Register<bit<16>,bit<16>>(1,16w0) fifo_cursor;
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_cursor) get_cursor = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_cursor) set_cursor = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; if (v==16w1535) { v=0; } else { v=v+1; } }
    };

    Register<bit<32>,bit<16>>(1536,32w0) fifo_expiry;
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_expiry) get_expiry = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_expiry) set_expiry = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; v=h.ev.until_tick; }
    };

    Register<bit<16>,bit<16>>(4096,16w0) fifo_dir_slot;
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_dir_slot) get_dir_slot = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_dir_slot) set_dir_slot = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; v=h.ev.fid[15:11] ++ h.ev.flow_slot[10:0]; }
    };

    Register<bit<32>,bit<16>>(4096,32w0) fifo_dir_time;
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_dir_time) get_dir_time = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_dir_time) set_dir_time = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; v=h.ev.until_tick; }
    };
    Register<bit<16>,bit<16>>(4096,16w0) fifo_dir_slot_b;
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_dir_slot_b) get_dir_slot_b = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_dir_slot_b) set_dir_slot_b = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; v=h.ev.fid[15:11] ++ h.ev.flow_slot[10:0]; }
    };

    Register<bit<32>,bit<16>>(4096,32w0) fifo_dir_time_b;
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_dir_time_b) get_dir_time_b = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_dir_time_b) set_dir_time_b = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; v=h.ev.until_tick; }
    };

    Hash<bit<32>>(HashAlgorithm_t.CRC32) gate_hash;
    bit<32> bucket; bit<32> delta; bit<32> previous_tag;
    bit<32> previous_epoch; bit<16> previous_count; bit<16> carry;

    Register<bit<32>,bit<32>>(256,32w0) source_addr;
    RegisterAction<bit<32>,bit<32>,bit<32>>(source_addr) exchange_addr = {
        void apply(inout bit<32> v,out bit<32> old) {
            old=v;
            if (h.ev.op==3) { v=h.ev.addr; }
        }
    };

    Register<bit<32>,bit<32>>(256,32w0) source_epoch;
    RegisterAction<bit<32>,bit<32>,bit<32>>(source_epoch) exchange_epoch = {
        void apply(inout bit<32> v,out bit<32> old) {
            old=v;
            if (h.ev.op==3) { v=h.ev.epoch; }
        }
    };

    Register<bit<16>,bit<32>>(256,16w0) source_count;
    RegisterAction<bit<16>,bit<32>,bit<16>>(source_count) exchange_count = {
        void apply(inout bit<16> v,out bit<16> old) {
            old=v;
            if (h.ev.op==3) { v=h.ev.count; }
        }
    };
    action reset_decay() { carry=0; }
    action decay_0() { carry=previous_count >> 0; }
    action decay_1() { carry=previous_count >> 1; }
    action decay_2() { carry=previous_count >> 2; }
    action decay_3() { carry=previous_count >> 3; }
    action decay_4() { carry=previous_count >> 4; }
    action decay_5() { carry=previous_count >> 5; }
    action decay_6() { carry=previous_count >> 6; }
    action decay_7() { carry=previous_count >> 7; }
    action decay_8() { carry=previous_count >> 8; }
    action decay_9() { carry=previous_count >> 9; }
    action decay_10() { carry=previous_count >> 10; }
    action decay_11() { carry=previous_count >> 11; }
    action decay_12() { carry=previous_count >> 12; }
    action decay_13() { carry=previous_count >> 13; }
    action decay_14() { carry=previous_count >> 14; }
    action decay_15() { carry=previous_count >> 15; }
    table decay {
        key = { delta: exact; }
        actions = { reset_decay; decay_0; decay_1; decay_2; decay_3; decay_4; decay_5; decay_6; decay_7; decay_8; decay_9; decay_10; decay_11; decay_12; decay_13; decay_14; decay_15; }
        size=16;
        const default_action=reset_decay();
        const entries = {
            0: decay_0();
            1: decay_1();
            2: decay_2();
            3: decay_3();
            4: decay_4();
            5: decay_5();
            6: decay_6();
            7: decay_7();
            8: decay_8();
            9: decay_9();
            10: decay_10();
            11: decay_11();
            12: decay_12();
            13: decay_13();
            14: decay_14();
            15: decay_15();
        }
    }
    bit<32> begin_us; bit<32> last_us;
    Register<bit<32>, bit<16>>(1536,32w0) reg_begin;
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_begin) get_begin = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_begin) init_begin = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=h.stamp.now[31:0]; }
    };
    Register<bit<32>, bit<16>>(1536,32w0) reg_last;
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_last) get_last = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_last) init_last = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=h.stamp.now[31:0]; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_last) push_last = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=h.stamp.now[31:0]; }
    };
    Register<bit<16>, bit<16>>(1536,16w0) reg_pk;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_pk) get_pk = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_pk) init_pk = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=16w1; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_pk) push_pk = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=v+1; }
    };
    Register<bit<16>, bit<16>>(1536,16w0) reg_mx;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_mx) get_mx = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_mx) init_mx = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=h.stamp.wire; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_mx) push_mx = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.stamp.wire>v) { v=h.stamp.wire; } }
    };
    Register<bit<16>, bit<16>>(1536,16w0) reg_sy;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_sy) get_sy = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_sy) init_sy = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=(bit<16>)h.tcp.flags[1:1]; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_sy) push_sy = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.tcp.flags[1:1]==1) { v=v+1; } }
    };
    Register<bit<16>, bit<16>>(1536,16w0) reg_ak;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_ak) get_ak = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_ak) init_ak = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=(bit<16>)h.tcp.flags[4:4]; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_ak) push_ak = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.tcp.flags[4:4]==1) { v=v+1; } }
    };
    Register<bit<16>, bit<16>>(1536,16w0) reg_fn;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_fn) get_fn = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_fn) init_fn = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=(bit<16>)h.tcp.flags[0:0]; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_fn) push_fn = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.tcp.flags[0:0]==1) { v=v+1; } }
    };
    action put_packets(bit<8> x) { h.ev.packets=x; }
    table bin_packets {
        key = { h.ev.pk: ternary; }
        actions = { put_packets; }
        size = 4;
        const default_action = put_packets(1);
        const entries = {
            16w0 &&& 16w65520: put_packets(0);
            16w16 &&& 16w65534: put_packets(0);
            16w18 &&& 16w65535: put_packets(0);
        }
    }

    action put_maximum(bit<8> x) { h.ev.maximum=x; }
    table bin_maximum {
        key = { h.ev.mx: ternary; }
        actions = { put_maximum; }
        size = 9;
        const default_action = put_maximum(2);
        const entries = {
            16w0 &&& 16w65408: put_maximum(0);
            16w128 &&& 16w65472: put_maximum(0);
            16w192 &&& 16w65504: put_maximum(0);
            16w224 &&& 16w65520: put_maximum(0);
            16w240 &&& 16w65532: put_maximum(0);
            16w244 &&& 16w65534: put_maximum(0);
            16w246 &&& 16w65534: put_maximum(1);
            16w248 &&& 16w65528: put_maximum(1);
        }
    }

    action put_duration(bit<8> x) { h.ev.duration=x; }
    table bin_duration {
        key = { h.ev.elapsed_us: ternary; }
        actions = { put_duration; }
        size = 74;
        const default_action = put_duration(5);
        const entries = {
            32w0 &&& 32w4294950912: put_duration(0);
            32w16384 &&& 32w4294966272: put_duration(0);
            32w17408 &&& 32w4294967168: put_duration(0);
            32w17536 &&& 32w4294967288: put_duration(0);
            32w17544 &&& 32w4294967294: put_duration(0);
            32w17546 &&& 32w4294967294: put_duration(1);
            32w17548 &&& 32w4294967292: put_duration(1);
            32w17552 &&& 32w4294967280: put_duration(1);
            32w17568 &&& 32w4294967264: put_duration(1);
            32w17600 &&& 32w4294967232: put_duration(1);
            32w17664 &&& 32w4294967040: put_duration(1);
            32w17920 &&& 32w4294966784: put_duration(1);
            32w18432 &&& 32w4294965248: put_duration(1);
            32w20480 &&& 32w4294963200: put_duration(1);
            32w24576 &&& 32w4294959104: put_duration(1);
            32w32768 &&& 32w4294950912: put_duration(1);
            32w49152 &&& 32w4294963200: put_duration(1);
            32w53248 &&& 32w4294965248: put_duration(1);
            32w55296 &&& 32w4294966784: put_duration(1);
            32w55808 &&& 32w4294967040: put_duration(1);
            32w56064 &&& 32w4294967264: put_duration(1);
            32w56096 &&& 32w4294967280: put_duration(1);
            32w56112 &&& 32w4294967292: put_duration(1);
            32w56116 &&& 32w4294967294: put_duration(1);
            32w56118 &&& 32w4294967294: put_duration(2);
            32w56120 &&& 32w4294967288: put_duration(2);
            32w56128 &&& 32w4294967232: put_duration(2);
            32w56192 &&& 32w4294967168: put_duration(2);
            32w56320 &&& 32w4294966272: put_duration(2);
            32w57344 &&& 32w4294959104: put_duration(2);
            32w65536 &&& 32w4294901760: put_duration(2);
            32w131072 &&& 32w4294836224: put_duration(2);
            32w262144 &&& 32w4294705152: put_duration(2);
            32w524288 &&& 32w4294443008: put_duration(2);
            32w1048576 &&& 32w4293918720: put_duration(2);
            32w2097152 &&& 32w4294443008: put_duration(2);
            32w2621440 &&& 32w4294705152: put_duration(2);
            32w2883584 &&& 32w4294934528: put_duration(2);
            32w2916352 &&& 32w4294950912: put_duration(2);
            32w2932736 &&& 32w4294963200: put_duration(2);
            32w2936832 &&& 32w4294966784: put_duration(2);
            32w2937344 &&& 32w4294967040: put_duration(2);
            32w2937600 &&& 32w4294967232: put_duration(2);
            32w2937664 &&& 32w4294967264: put_duration(2);
            32w2937696 &&& 32w4294967280: put_duration(2);
            32w2937712 &&& 32w4294967280: put_duration(3);
            32w2937728 &&& 32w4294967168: put_duration(3);
            32w2937856 &&& 32w4294966272: put_duration(3);
            32w2938880 &&& 32w4294965248: put_duration(3);
            32w2940928 &&& 32w4294959104: put_duration(3);
            32w2949120 &&& 32w4294901760: put_duration(3);
            32w3014656 &&& 32w4294963200: put_duration(3);
            32w3018752 &&& 32w4294966272: put_duration(3);
            32w3019776 &&& 32w4294966784: put_duration(3);
            32w3020288 &&& 32w4294967040: put_duration(3);
            32w3020544 &&& 32w4294967264: put_duration(3);
            32w3020576 &&& 32w4294967294: put_duration(3);
            32w3020578 &&& 32w4294967294: put_duration(4);
            32w3020580 &&& 32w4294967292: put_duration(4);
            32w3020584 &&& 32w4294967288: put_duration(4);
            32w3020592 &&& 32w4294967280: put_duration(4);
            32w3020608 &&& 32w4294967232: put_duration(4);
            32w3020672 &&& 32w4294967168: put_duration(4);
            32w3020800 &&& 32w4294965248: put_duration(4);
            32w3022848 &&& 32w4294963200: put_duration(4);
            32w3026944 &&& 32w4294965248: put_duration(4);
            32w3028992 &&& 32w4294966272: put_duration(4);
            32w3030016 &&& 32w4294967040: put_duration(4);
            32w3030272 &&& 32w4294967264: put_duration(4);
            32w3030304 &&& 32w4294967288: put_duration(4);
            32w3030312 &&& 32w4294967292: put_duration(4);
            32w3030316 &&& 32w4294967294: put_duration(4);
            32w3030318 &&& 32w4294967295: put_duration(4);
        }
    }

    action put_syn(bit<8> x) { h.ev.syn=x; }
    table bin_syn {
        key = { h.ev.sy: ternary; }
        actions = { put_syn; }
        size = 2;
        const default_action = put_syn(1);
        const entries = {
            16w0 &&& 16w65532: put_syn(0);
        }
    }

    action put_ack(bit<8> x) { h.ev.ack=x; }
    table bin_ack {
        key = { h.ev.ak: ternary; }
        actions = { put_ack; }
        size = 7;
        const default_action = put_ack(3);
        const entries = {
            16w0 &&& 16w65535: put_ack(0);
            16w1 &&& 16w65535: put_ack(1);
            16w2 &&& 16w65535: put_ack(1);
            16w3 &&& 16w65535: put_ack(2);
            16w4 &&& 16w65532: put_ack(2);
            16w8 &&& 16w65535: put_ack(2);
        }
    }

    action put_fin(bit<8> x) { h.ev.fin=x; }
    table bin_fin {
        key = { h.ev.fn: ternary; }
        actions = { put_fin; }
        size = 3;
        const default_action = put_fin(2);
        const entries = {
            16w0 &&& 16w65535: put_fin(0);
            16w1 &&& 16w65535: put_fin(1);
        }
    }
    bit<32> c0; bit<32> c1; bit<32> c2; bit<32> c3; bit<32> c4;
    bit<32> d0; bit<32> d1; bit<32> d2; bit<32> d3; bit<32> d4;

    action cuts(bit<32> a0,bit<32> a1,bit<32> a2,bit<32> a3,bit<32> a4) {
        c0=a0; c1=a1; c2=a2; c3=a3; c4=a4;
    }
    table thresholds {
        key = { h.ev.pk: exact; }
        actions = { cuts; }
        size = 4096;
        const default_action = cuts(35000000,35000000,35000000,35000000,35000000);

    }
    action assign_iat(bit<8> x) { h.ev.iat=x; }
    table iat_code {
        key = {

            d0[31:31]: ternary;
            d1[31:31]: ternary;
            d2[31:31]: ternary;
            d3[31:31]: ternary;
            d4[31:31]: ternary;
        }
        actions = { assign_iat; }
        size = 16;
        const default_action = assign_iat(255);
        const entries = {

            (0,0,0,0,0): assign_iat(1);
            (1,0,0,0,0): assign_iat(2);
            (1,1,0,0,0): assign_iat(3);
            (1,1,1,0,0): assign_iat(4);
            (1,1,1,1,0): assign_iat(5);
            (1,1,1,1,1): assign_iat(6);
        }
    }
    action vote(bit<8> label) { h.ev.prediction = label; }
    table dt {
        key = {
            h.ev.packets : exact;
            h.ev.maximum : exact;
            h.ev.duration : exact;
            h.ev.iat : exact;
            h.ev.syn : exact;
            h.ev.ack : exact;
            h.ev.fin : exact;
        }
        actions = { vote; NoAction; }

        size = 8192;
        const default_action = NoAction();
    }


    action calc_elapsed() {
        h.ev.elapsed_us=last_us-begin_us;
    }
    table step_elapsed {
        actions = { calc_elapsed; }
        const default_action = calc_elapsed();
    }

    action calc_diff() {
        d0=c0-h.ev.elapsed_us;
            d1=c1-h.ev.elapsed_us;
            d2=c2-h.ev.elapsed_us;
            d3=c3-h.ev.elapsed_us;
            d4=c4-h.ev.elapsed_us;
    }
    table step_diff {
        actions = { calc_diff; }
        const default_action = calc_diff();
    }

    bit<1> eligible;
    action time_deltas() {
        diff_a=h.ev.tick-end_a;
        diff_b=h.ev.tick-end_b;
        slot_diff=h.ev.tick-busy_until;
    }
    action select_a() {
        old_slot=(bit<16>)word_a[10:0]; old_until=end_a;
        dir_diff=diff_a; same_id=match_a; h.ev.reserved_hi=0;
    }
    action select_b() {
        old_slot=(bit<16>)word_b[10:0]; old_until=end_b;
        dir_diff=diff_b; same_id=match_b; h.ev.reserved_hi=1;
    }
    table select_way {
        key = {
            diff_a[31:31]: exact;
            diff_b[31:31]: exact;
            match_a: exact;
            match_b: exact;
        }
        actions = { select_a; select_b; }
        size = 16;
        const default_action = select_a();
        const entries = {
            (0, 0, 0, 0): select_a();
            (0, 0, 0, 1): select_a();
            (0, 0, 1, 0): select_a();
            (0, 0, 1, 1): select_a();
            (0, 1, 0, 0): select_a();
            (0, 1, 0, 1): select_b();
            (0, 1, 1, 0): select_a();
            (0, 1, 1, 1): select_b();
            (1, 0, 0, 0): select_b();
            (1, 0, 0, 1): select_b();
            (1, 0, 1, 0): select_a();
            (1, 0, 1, 1): select_a();
            (1, 1, 0, 0): select_a();
            (1, 1, 0, 1): select_b();
            (1, 1, 1, 0): select_a();
            (1, 1, 1, 1): select_a();
        }
    }
    table time_math {
        actions = { time_deltas; }
        const default_action = time_deltas();
        size = 1;
    }
    action mark_gate(bit<1> x) { eligible=x; }
    table gate_bit {
        key = { carry: exact; }
        actions = { mark_gate; }
        const default_action = mark_gate(1);
        size = 2;
        const entries = { 0: mark_gate(0); }
    }
    action use_head() {
        h.ev.result=0; h.ev.flow_slot=head_idx; h.ev.until_tick=proposed;
    }
    action deny_gate() {
        h.ev.result=1; h.ev.flow_slot=65535; h.ev.until_tick=0;
    }
    action deny_full() {
        h.ev.result=2; h.ev.flow_slot=65535; h.ev.until_tick=0;
    }
    action reuse_active() {
        h.ev.result=3; h.ev.flow_slot=old_slot; h.ev.until_tick=old_until;
    }
    action deny_collision() {
        h.ev.result=4; h.ev.flow_slot=65535; h.ev.until_tick=0;
    }
    table choose_slot {
        key = {
            dir_diff[31:31]: exact;
            eligible: exact;
            slot_diff[31:31]: exact;
            same_id: exact;
        }
        actions = { use_head; deny_gate; deny_full; reuse_active; deny_collision; }
        size = 16;
        const default_action = deny_gate();
        const entries = {
            (0, 0, 0, 0): deny_gate();
            (0, 0, 0, 1): deny_gate();
            (0, 0, 1, 0): deny_gate();
            (0, 0, 1, 1): deny_gate();
            (0, 1, 0, 0): use_head();
            (0, 1, 0, 1): use_head();
            (0, 1, 1, 0): deny_full();
            (0, 1, 1, 1): deny_full();
            (1, 0, 0, 0): deny_gate();
            (1, 0, 0, 1): reuse_active();
            (1, 0, 1, 0): deny_gate();
            (1, 0, 1, 1): reuse_active();
            (1, 1, 0, 0): deny_collision();
            (1, 1, 0, 1): reuse_active();
            (1, 1, 1, 0): deny_full();
            (1, 1, 1, 1): reuse_active();
        }
    }
    action zero_dir_time() { end_a=0; }
    action read_dir_time() { end_a=get_dir_time.execute(dir_index); }
    action write_dir_time() { end_a=set_dir_time.execute(dir_index); }
    table access_dir_time {
        key = { wr_a: exact; }
        actions = { read_dir_time; write_dir_time; zero_dir_time; }
        const default_action = zero_dir_time();
        const entries = { 0: read_dir_time(); 1: write_dir_time(); }
        size = 2;
    }
    action zero_dir_slot() { word_a=0; }
    action read_dir_slot() { word_a=get_dir_slot.execute(dir_index); }
    action write_dir_slot() { word_a=set_dir_slot.execute(dir_index); }
    table access_dir_slot {
        key = { wr_a: exact; }
        actions = { read_dir_slot; write_dir_slot; zero_dir_slot; }
        const default_action = zero_dir_slot();
        const entries = { 0: read_dir_slot(); 1: write_dir_slot(); }
        size = 2;
    }
    action zero_dir_time_b() { end_b=0; }
    action read_dir_time_b() { end_b=get_dir_time_b.execute(dir_index); }
    action write_dir_time_b() { end_b=set_dir_time_b.execute(dir_index); }
    table access_dir_time_b {
        key = { wr_b: exact; }
        actions = { read_dir_time_b; write_dir_time_b; zero_dir_time_b; }
        const default_action = zero_dir_time_b();
        const entries = { 0: read_dir_time_b(); 1: write_dir_time_b(); }
        size = 2;
    }
    action zero_dir_slot_b() { word_b=0; }
    action read_dir_slot_b() { word_b=get_dir_slot_b.execute(dir_index); }
    action write_dir_slot_b() { word_b=set_dir_slot_b.execute(dir_index); }
    table access_dir_slot_b {
        key = { wr_b: exact; }
        actions = { read_dir_slot_b; write_dir_slot_b; zero_dir_slot_b; }
        const default_action = zero_dir_slot_b();
        const entries = { 0: read_dir_slot_b(); 1: write_dir_slot_b(); }
        size = 2;
    }
    apply {
        tm.bypass_egress = 1w1;
        tm.ucast_egress_port = 2;
        if (fp.parser_err == 0 && h.ev.isValid() && ig.ingress_port == 1 && m.initialized == 1) {
            h.ev.alarm=0;
            if (h.ev.op==2 || h.ev.op==3) {
                dir_index=(bit<16>)h.ev.fid[11:0];
                bucket=gate_hash.get({h.ev.addr});
                bucket=bucket & 32w255;
                h.ev.slot=bucket[7:0];
                previous_tag=exchange_addr.execute(bucket);
                previous_epoch=exchange_epoch.execute(bucket);
                previous_count=exchange_count.execute(bucket);
                wr_a=0; wr_b=0;
                if (h.ev.op==3 && h.ev.result==0) {
                    if (h.ev.reserved_hi[0:0]==1) { wr_b=1; }
                    else { wr_a=1; }
                }
                access_dir_time.apply();
                access_dir_slot.apply();
                access_dir_time_b.apply();
                access_dir_slot_b.apply();
                if (h.ev.op==2) {
                    delta=h.ev.epoch-previous_epoch;
                    decay.apply();
                    if (previous_tag!=h.ev.addr) { carry=0; }
                    h.ev.count=carry |+| 16w1;
                    head_idx=get_cursor.execute(16w0);
                    busy_until=get_expiry.execute(head_idx);
                    match_a=0; match_b=0;
                    if (word_a[15:11]==h.ev.fid[15:11]) { match_a=1; }
                    if (word_b[15:11]==h.ev.fid[15:11]) { match_b=1; }
                    time_math.apply();
                    select_way.apply();
                    gate_bit.apply();
                    proposed=h.ev.tick+32w6;
                    if (h.ev.partial==1) { proposed=h.ev.tick+32w7; }
                    choose_slot.apply();
                } else if (h.ev.result==0) {
                    set_cursor.execute(16w0);
                    set_expiry.execute(h.ev.flow_slot);

                }
            } else if (h.ev.op == 0) {
                if (h.ev.partial == 1) { init_begin.execute(h.ev.flow_slot); }
                if (h.ev.partial == 1) { init_last.execute(h.ev.flow_slot); } else { push_last.execute(h.ev.flow_slot); }
                if (h.ev.partial == 1) { init_pk.execute(h.ev.flow_slot); } else { push_pk.execute(h.ev.flow_slot); }
                if (h.ev.partial == 1) { init_mx.execute(h.ev.flow_slot); } else { push_mx.execute(h.ev.flow_slot); }
                if (h.ev.partial == 1) { init_sy.execute(h.ev.flow_slot); } else { push_sy.execute(h.ev.flow_slot); }
                if (h.ev.partial == 1) { init_ak.execute(h.ev.flow_slot); } else { push_ak.execute(h.ev.flow_slot); }
                if (h.ev.partial == 1) { init_fn.execute(h.ev.flow_slot); } else { push_fn.execute(h.ev.flow_slot); }
            } else {
                begin_us=get_begin.execute(h.ev.flow_slot);
                last_us=get_last.execute(h.ev.flow_slot);
                h.ev.pk=get_pk.execute(h.ev.flow_slot);
                h.ev.mx=get_mx.execute(h.ev.flow_slot);
                h.ev.sy=get_sy.execute(h.ev.flow_slot);
                h.ev.ak=get_ak.execute(h.ev.flow_slot);
                h.ev.fn=get_fn.execute(h.ev.flow_slot);
                step_elapsed.apply();
            bin_packets.apply();
            bin_maximum.apply();
            bin_duration.apply();
            bin_syn.apply();
            bin_ack.apply();
            bin_fin.apply();
            thresholds.apply();
            step_diff.apply();
            iat_code.apply();
            if (h.ev.elapsed_us == 0 || h.ev.pk == 1) { h.ev.iat=0; }
            h.ev.prediction=255;
            dt.apply();
            h.ev.alarm=h.ev.prediction;
            }
        } else { dp.drop_ctl = 1; }
    }
}
control Emit(packet_out pkt, inout headers_t h, in meta_t m,
             in ingress_intrinsic_metadata_for_deparser_t dp) {
    apply { pkt.emit(h.eth); pkt.emit(h.ev); }
}
Pipeline(Parse(),Classify(),Emit(),EmptyEgressParser(),EmptyEgress(),EmptyEgressDeparser()) pipe;
Switch(pipe) main;
