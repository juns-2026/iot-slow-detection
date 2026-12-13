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
            default: accept;
        }
    }
    state commit_slot {
        transition select(h.ev.flow_slot) {
            16w0 &&& 16w65024: valid_event;
            16w512 &&& 16w65280: valid_event;
            default: accept;
        }
    }
    state check_slot {
        transition select(h.ev.flow_slot) {
            16w0 &&& 16w65024: valid_slot;
            16w512 &&& 16w65280: valid_slot;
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



    bit<16> head_idx; bit<16> old_slot;
    bit<32> old_until; bit<32> busy_until;
    bit<32> dir_diff; bit<32> slot_diff;
    bit<32> proposed;

    Register<bit<16>,bit<16>>(1,16w0) fifo_cursor;
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_cursor) get_cursor = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_cursor) set_cursor = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; if (v==16w767) { v=0; } else { v=v+1; } }
    };

    Register<bit<32>,bit<16>>(768,32w0) fifo_expiry;
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_expiry) get_expiry = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_expiry) set_expiry = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; v=h.ev.until_tick; }
    };

    Register<bit<16>,bit<16>>(32768,16w0) fifo_dir_slot;
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_dir_slot) get_dir_slot = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(fifo_dir_slot) set_dir_slot = {
        void apply(inout bit<16> v, out bit<16> old) { old=v; v=h.ev.flow_slot; }
    };

    Register<bit<32>,bit<16>>(32768,32w0) fifo_dir_time;
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_dir_time) get_dir_time = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(fifo_dir_time) set_dir_time = {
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

    bit<1> eligible;
    action time_deltas() {
        dir_diff=h.ev.tick-old_until;
        slot_diff=h.ev.tick-busy_until;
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
    table choose_slot {
        key = {
            dir_diff[31:31]: exact;
            eligible: exact;
            slot_diff[31:31]: exact;
        }
        actions = { use_head; deny_gate; deny_full; reuse_active; }
        size = 8;
        const default_action = deny_gate();
        const entries = {
            (0, 0, 0): deny_gate();
            (0, 0, 1): deny_gate();
            (0, 1, 0): use_head();
            (0, 1, 1): deny_full();
            (1, 0, 0): reuse_active();
            (1, 0, 1): reuse_active();
            (1, 1, 0): reuse_active();
            (1, 1, 1): reuse_active();
        }
    }
    apply {
        tm.bypass_egress = 1w1;
        tm.ucast_egress_port = 2;
        if (fp.parser_err == 0 && h.ev.isValid() && ig.ingress_port == 1 && m.initialized == 1) {
            h.ev.alarm=0;
            if (h.ev.op==2 || h.ev.op==3) {
                bucket=gate_hash.get({h.ev.addr});
                bucket=bucket & 32w255;
                h.ev.slot=bucket[7:0];
                previous_tag=exchange_addr.execute(bucket);
                previous_epoch=exchange_epoch.execute(bucket);
                previous_count=exchange_count.execute(bucket);
                if (h.ev.op==2) {
                    delta=h.ev.epoch-previous_epoch;
                    decay.apply();
                    if (previous_tag!=h.ev.addr) { carry=0; }
                    h.ev.count=carry |+| 16w1;
                    head_idx=get_cursor.execute(16w0);
                    busy_until=get_expiry.execute(head_idx);
                    old_slot=get_dir_slot.execute(h.ev.fid);
                    old_until=get_dir_time.execute(h.ev.fid);
                    time_math.apply();
                    gate_bit.apply();
                    proposed=h.ev.tick+32w6;
                    if (h.ev.partial==1) { proposed=h.ev.tick+32w7; }
                    choose_slot.apply();
                } else if (h.ev.result==0) {
                    set_cursor.execute(16w0);
                    set_expiry.execute(h.ev.flow_slot);
                    set_dir_slot.execute(h.ev.fid);
                    set_dir_time.execute(h.ev.fid);
                }
            } else { dp.drop_ctl=1; }
        } else { dp.drop_ctl = 1; }
    }
}
control Emit(packet_out pkt, inout headers_t h, in meta_t m,
             in ingress_intrinsic_metadata_for_deparser_t dp) {
    apply { pkt.emit(h.eth); pkt.emit(h.ev); }
}
Pipeline(Parse(),Classify(),Emit(),EmptyEgressParser(),EmptyEgress(),EmptyEgressDeparser()) pipe;
Switch(pipe) main;
