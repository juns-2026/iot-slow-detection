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
            1: ok; 2: ok;
            3: check;
            4: check;
            default: accept;
        }
    }
    state check {
        transition select(h.ev.flow_slot[15:10]) { 0: ok; default: accept; }
    }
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
            if (v==31) { v=0; } else { v=v+1; }
        }
    };
    Register<bit<32>,bit<8>>(32,32w0xffffffff) bitmap;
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
        size = 32;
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
    apply {
        tm.bypass_egress=1; tm.ucast_egress_port=2;
        if (fp.parser_err==0 && h.ev.isValid() && ig.ingress_port==1 && m.initialized==1) {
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
                idx=(bit<8>)h.ev.flow_slot[9:5];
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
        } else { dp.drop_ctl=1; }
    }
}
control Emit(packet_out pkt, inout headers_t h, in meta_t m,
             in ingress_intrinsic_metadata_for_deparser_t dp) {
    apply { pkt.emit(h.eth); pkt.emit(h.ev); }
}
Pipeline(Parse(),Classify(),Emit(),EmptyEgressParser(),EmptyEgress(),EmptyEgressDeparser()) pipe;
Switch(pipe) main;
