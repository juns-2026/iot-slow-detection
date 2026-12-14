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
struct meta_t { bit<32> slot_mask; bit<1> initialized; }
parser Parse(packet_in pkt, out headers_t h, out meta_t m, out ingress_intrinsic_metadata_t ig) {
    TofinoIngressParser() native_parser;
    state start { m.slot_mask=0; m.initialized=0; native_parser.apply(pkt,ig); transition ethernet; }
    state ethernet {
        pkt.extract(h.eth);
        transition select(h.eth.kind) { 16w0x88b5: read_event; default: accept; }
    }
    state read_event {
        pkt.extract(h.ev);
        transition select(h.ev.op) {
            5: ok; 6: ok; 1: ok; 2: ok; 0: check; 7: check;
            3: check;
            4: check;
            default: accept;
        }
    }
    state check {
        transition select(h.ev.flow_slot[15:11]) { 0: checked; default: accept; }
    }
    state checked { transition select(h.ev.op) { 0: data_in; default: ok; } }
    state data_in { pkt.extract(h.stamp); pkt.extract(h.ip); pkt.extract(h.tcp); transition ok; }
    state ok { m.initialized=1; transition accept; }
}
control Classify(inout headers_t h, inout meta_t m, in ingress_intrinsic_metadata_t ig,
    in ingress_intrinsic_metadata_from_parser_t fp,
    inout ingress_intrinsic_metadata_for_deparser_t dp,
    inout ingress_intrinsic_metadata_for_tm_t tm) {




    bit<16> di; bit<32> a_old; bit<32> b_old; bit<1> success;

    Register<bit<32>,bit<16>>(4096,32w0) way_a;
    RegisterAction<bit<32>,bit<16>,bit<32>>(way_a) read_a = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<1>>(way_a) change_a = {
        void apply(inout bit<32> v,out bit<1> ok) {
            if (v==h.ev.addr) { v=h.ev.epoch; ok=1; } else { ok=0; }
        }
    };

    Register<bit<32>,bit<16>>(4096,32w0) way_b;
    RegisterAction<bit<32>,bit<16>,bit<32>>(way_b) read_b = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<1>>(way_b) change_b = {
        void apply(inout bit<32> v,out bit<1> ok) {
            if (v==h.ev.addr) { v=h.ev.epoch; ok=1; } else { ok=0; }
        }
    };
    bit<8> idx;
    bit<32> word;
    
    Register<bit<8>,bit<8>>(1,8w0) cursor;
    RegisterAction<bit<8>,bit<8>,bit<8>>(cursor) rotate = {
        void apply(inout bit<8> v,out bit<8> old) {
            old=v;
            if (v==63) { v=0; } else { v=v+1; }
        }
    };
    Register<bit<32>,bit<8>>(64,32w0xffffffff) bitmap;
    RegisterAction<bit<32>,bit<8>,bit<32>>(bitmap) inspect = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<8>,bit<32>>(bitmap) take = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=v & m.slot_mask; }
    };
    RegisterAction<bit<32>,bit<8>,bit<32>>(bitmap) release_bit = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=v | m.slot_mask; }
    };
    action make_mask(bit<32> x) { m.slot_mask=x; }
    table masks {
        key = { h.ev.op: exact; h.ev.flow_slot[4:0]: exact; }
        actions = { make_mask; }
        size = 64;
        const default_action = make_mask(0);
        const entries = {
            (3,0): make_mask(32w4294967294);
            (4,0): make_mask(32w1);
            (3,1): make_mask(32w4294967293);
            (4,1): make_mask(32w2);
            (3,2): make_mask(32w4294967291);
            (4,2): make_mask(32w4);
            (3,3): make_mask(32w4294967287);
            (4,3): make_mask(32w8);
            (3,4): make_mask(32w4294967279);
            (4,4): make_mask(32w16);
            (3,5): make_mask(32w4294967263);
            (4,5): make_mask(32w32);
            (3,6): make_mask(32w4294967231);
            (4,6): make_mask(32w64);
            (3,7): make_mask(32w4294967167);
            (4,7): make_mask(32w128);
            (3,8): make_mask(32w4294967039);
            (4,8): make_mask(32w256);
            (3,9): make_mask(32w4294966783);
            (4,9): make_mask(32w512);
            (3,10): make_mask(32w4294966271);
            (4,10): make_mask(32w1024);
            (3,11): make_mask(32w4294965247);
            (4,11): make_mask(32w2048);
            (3,12): make_mask(32w4294963199);
            (4,12): make_mask(32w4096);
            (3,13): make_mask(32w4294959103);
            (4,13): make_mask(32w8192);
            (3,14): make_mask(32w4294950911);
            (4,14): make_mask(32w16384);
            (3,15): make_mask(32w4294934527);
            (4,15): make_mask(32w32768);
            (3,16): make_mask(32w4294901759);
            (4,16): make_mask(32w65536);
            (3,17): make_mask(32w4294836223);
            (4,17): make_mask(32w131072);
            (3,18): make_mask(32w4294705151);
            (4,18): make_mask(32w262144);
            (3,19): make_mask(32w4294443007);
            (4,19): make_mask(32w524288);
            (3,20): make_mask(32w4293918719);
            (4,20): make_mask(32w1048576);
            (3,21): make_mask(32w4292870143);
            (4,21): make_mask(32w2097152);
            (3,22): make_mask(32w4290772991);
            (4,22): make_mask(32w4194304);
            (3,23): make_mask(32w4286578687);
            (4,23): make_mask(32w8388608);
            (3,24): make_mask(32w4278190079);
            (4,24): make_mask(32w16777216);
            (3,25): make_mask(32w4261412863);
            (4,25): make_mask(32w33554432);
            (3,26): make_mask(32w4227858431);
            (4,26): make_mask(32w67108864);
            (3,27): make_mask(32w4160749567);
            (4,27): make_mask(32w134217728);
            (3,28): make_mask(32w4026531839);
            (4,28): make_mask(32w268435456);
            (3,29): make_mask(32w3758096383);
            (4,29): make_mask(32w536870912);
            (3,30): make_mask(32w3221225471);
            (4,30): make_mask(32w1073741824);
            (3,31): make_mask(32w2147483647);
            (4,31): make_mask(32w2147483648);
        }
    }
    bit<16> base;
    action set_base(bit<16> x) { base=x; }
    table group_base {
        key = { idx: exact; }
        actions = { set_base; }
        size = 64;
        const default_action = set_base(0);
        const entries = {
            0: set_base(0);
            1: set_base(32);
            2: set_base(64);
            3: set_base(96);
            4: set_base(128);
            5: set_base(160);
            6: set_base(192);
            7: set_base(224);
            8: set_base(256);
            9: set_base(288);
            10: set_base(320);
            11: set_base(352);
            12: set_base(384);
            13: set_base(416);
            14: set_base(448);
            15: set_base(480);
            16: set_base(512);
            17: set_base(544);
            18: set_base(576);
            19: set_base(608);
            20: set_base(640);
            21: set_base(672);
            22: set_base(704);
            23: set_base(736);
            24: set_base(768);
            25: set_base(800);
            26: set_base(832);
            27: set_base(864);
            28: set_base(896);
            29: set_base(928);
            30: set_base(960);
            31: set_base(992);
            32: set_base(1024);
            33: set_base(1056);
            34: set_base(1088);
            35: set_base(1120);
            36: set_base(1152);
            37: set_base(1184);
            38: set_base(1216);
            39: set_base(1248);
            40: set_base(1280);
            41: set_base(1312);
            42: set_base(1344);
            43: set_base(1376);
            44: set_base(1408);
            45: set_base(1440);
            46: set_base(1472);
            47: set_base(1504);
            48: set_base(1536);
            49: set_base(1568);
            50: set_base(1600);
            51: set_base(1632);
            52: set_base(1664);
            53: set_base(1696);
            54: set_base(1728);
            55: set_base(1760);
            56: set_base(1792);
            57: set_base(1824);
            58: set_base(1856);
            59: set_base(1888);
            60: set_base(1920);
            61: set_base(1952);
            62: set_base(1984);
            63: set_base(2016);
        }
    }
    action choose(bit<16> b) { h.ev.flow_slot=base+b; h.ev.result=0; }
    action empty_word() { h.ev.flow_slot=65535; h.ev.result=2; }
    table priority_bit {
        key = { word: ternary; }
        actions = { choose; empty_word; }
        size = 32;
        const default_action = empty_word();
        const entries = {
            32w1 &&& 32w1: choose(0);
            32w2 &&& 32w3: choose(1);
            32w4 &&& 32w7: choose(2);
            32w8 &&& 32w15: choose(3);
            32w16 &&& 32w31: choose(4);
            32w32 &&& 32w63: choose(5);
            32w64 &&& 32w127: choose(6);
            32w128 &&& 32w255: choose(7);
            32w256 &&& 32w511: choose(8);
            32w512 &&& 32w1023: choose(9);
            32w1024 &&& 32w2047: choose(10);
            32w2048 &&& 32w4095: choose(11);
            32w4096 &&& 32w8191: choose(12);
            32w8192 &&& 32w16383: choose(13);
            32w16384 &&& 32w32767: choose(14);
            32w32768 &&& 32w65535: choose(15);
            32w65536 &&& 32w131071: choose(16);
            32w131072 &&& 32w262143: choose(17);
            32w262144 &&& 32w524287: choose(18);
            32w524288 &&& 32w1048575: choose(19);
            32w1048576 &&& 32w2097151: choose(20);
            32w2097152 &&& 32w4194303: choose(21);
            32w4194304 &&& 32w8388607: choose(22);
            32w8388608 &&& 32w16777215: choose(23);
            32w16777216 &&& 32w33554431: choose(24);
            32w33554432 &&& 32w67108863: choose(25);
            32w67108864 &&& 32w134217727: choose(26);
            32w134217728 &&& 32w268435455: choose(27);
            32w268435456 &&& 32w536870911: choose(28);
            32w536870912 &&& 32w1073741823: choose(29);
            32w1073741824 &&& 32w2147483647: choose(30);
            32w2147483648 &&& 32w4294967295: choose(31);
        }
    }
    bit<32> begin_us; bit<32> last_us;
    Register<bit<32>, bit<16>>(2048,32w0) reg_begin;
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_begin) get_begin = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_begin) init_begin = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=h.stamp.now[31:0]; }
    };
    Register<bit<32>, bit<16>>(2048,32w0) reg_last;
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_last) get_last = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_last) init_last = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=h.stamp.now[31:0]; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_last) push_last = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=h.stamp.now[31:0]; }
    };
    Register<bit<16>, bit<16>>(2048,16w0) reg_pk;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_pk) get_pk = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_pk) init_pk = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=16w1; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_pk) push_pk = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=v+1; }
    };
    Register<bit<16>, bit<16>>(2048,16w0) reg_mx;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_mx) get_mx = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_mx) init_mx = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=h.stamp.wire; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_mx) push_mx = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.stamp.wire>v) { v=h.stamp.wire; } }
    };
    Register<bit<16>, bit<16>>(2048,16w0) reg_sy;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_sy) get_sy = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_sy) init_sy = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=(bit<16>)h.tcp.flags[1:1]; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_sy) push_sy = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.tcp.flags[1:1]==1) { v=v+1; } }
    };
    Register<bit<16>, bit<16>>(2048,16w0) reg_ak;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_ak) get_ak = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_ak) init_ak = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=(bit<16>)h.tcp.flags[4:4]; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_ak) push_ak = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.tcp.flags[4:4]==1) { v=v+1; } }
    };
    Register<bit<16>, bit<16>>(2048,16w0) reg_fn;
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

    Hash<bit<32>>(HashAlgorithm_t.CRC32) gate_hash;
    bit<32> bucket; bit<32> delta; bit<32> previous_tag;
    bit<32> previous_epoch; bit<16> previous_count; bit<16> carry;

    Register<bit<32>,bit<32>>(256,32w0) source_addr;
    RegisterAction<bit<32>,bit<32>,bit<32>>(source_addr) exchange_addr = {
        void apply(inout bit<32> v,out bit<32> old) {
            old=v;
            if (h.ev.op==6) { v=h.ev.addr; }
        }
    };


    bit<32> pair_old;
    Register<bit<32>,bit<32>>(256,32w0) source_pair;
    RegisterAction<bit<32>,bit<32>,bit<32>>(source_pair) exchange_pair = {
        void apply(inout bit<32> v,out bit<32> old) {
            old=v;
            if (h.ev.op==6) { v=h.ev.reserved_hi; }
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

    action mark_gate(bit<8> verdict) { h.ev.result=verdict; }
    table gate_bit {
        key = { carry: exact; }
        actions = { mark_gate; }
        const default_action = mark_gate(1);
        size = 2;
        const entries = { 0: mark_gate(0); }
    }
    apply {
        tm.bypass_egress=1; tm.ucast_egress_port=2;
        if (fp.parser_err==0 && h.ev.isValid() && ig.ingress_port==1 && m.initialized==1) {
            if (h.ev.op==5 || h.ev.op==6) {
                bucket=gate_hash.get({h.ev.addr});
                bucket=bucket & 32w255;
                h.ev.slot=bucket[7:0];
                previous_tag=exchange_addr.execute(bucket);

                pair_old=exchange_pair.execute(bucket);
                previous_count=pair_old[15:0];
                previous_epoch=(bit<32>)pair_old[31:16];

                if (h.ev.op==5) {
                    delta=h.ev.epoch-previous_epoch;
                    decay.apply();
                    if (previous_tag!=h.ev.addr) { carry=0; }
                    h.ev.count=carry |+| 16w1;

                    gate_bit.apply();
                }
            } else if (h.ev.op==0 || h.ev.op==7) {
                if (h.ev.op == 0) {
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
            } else {
            di=(bit<16>)h.ev.fid[11:0];
            word=0;
            if (h.ev.op==1) {
                a_old=read_a.execute(di);
                b_old=read_b.execute(di);
                h.ev.addr=a_old; h.ev.epoch=b_old;
            } else if (h.ev.op==2) {
                idx=rotate.execute(8w0);
                word=inspect.execute(idx);
                group_base.apply(); priority_bit.apply();
            } else {
                idx=(bit<8>)h.ev.flow_slot[10:5];
                if (masks.apply().hit) {
                    if (h.ev.slot==0) { success=change_a.execute(di); }
                    else { success=change_b.execute(di); }
                    if (success==1) {
                        h.ev.result=0;
                        if (h.ev.op==3) { word=take.execute(idx); }
                        else { word=release_bit.execute(idx); }
                    } else { h.ev.result=3; }
                } else { dp.drop_ctl=1; }
            }
            h.ev.reserved_hi=word;
            }
        } else { dp.drop_ctl=1; }
    }
}
control Emit(packet_out pkt, inout headers_t h, in meta_t m,
             in ingress_intrinsic_metadata_for_deparser_t dp) {
    apply { pkt.emit(h.eth); pkt.emit(h.ev); }
}
Pipeline(Parse(),Classify(),Emit(),EmptyEgressParser(),EmptyEgress(),EmptyEgressDeparser()) pipe;
Switch(pipe) main;
