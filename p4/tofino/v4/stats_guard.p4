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

    bit<32> begin_us; bit<32> last_us;
    Register<bit<32>, bit<16>>(768,32w0) reg_begin;
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_begin) get_begin = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_begin) init_begin = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=h.stamp.now[31:0]; }
    };
    Register<bit<32>, bit<16>>(768,32w0) reg_last;
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_last) get_last = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_last) init_last = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=h.stamp.now[31:0]; }
    };
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_last) push_last = {
        void apply(inout bit<32> v,out bit<32> old) { old=v; v=h.stamp.now[31:0]; }
    };
    Register<bit<16>, bit<16>>(768,16w0) reg_pk;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_pk) get_pk = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_pk) init_pk = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=16w1; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_pk) push_pk = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=v+1; }
    };
    Register<bit<16>, bit<16>>(768,16w0) reg_mx;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_mx) get_mx = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_mx) init_mx = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=h.stamp.wire; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_mx) push_mx = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.stamp.wire>v) { v=h.stamp.wire; } }
    };
    Register<bit<16>, bit<16>>(768,16w0) reg_sy;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_sy) get_sy = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_sy) init_sy = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=(bit<16>)h.tcp.flags[1:1]; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_sy) push_sy = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.tcp.flags[1:1]==1) { v=v+1; } }
    };
    Register<bit<16>, bit<16>>(768,16w0) reg_ak;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_ak) get_ak = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_ak) init_ak = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=(bit<16>)h.tcp.flags[4:4]; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_ak) push_ak = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.tcp.flags[4:4]==1) { v=v+1; } }
    };
    Register<bit<16>, bit<16>>(768,16w0) reg_fn;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_fn) get_fn = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_fn) init_fn = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; v=(bit<16>)h.tcp.flags[0:0]; }
    };
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_fn) push_fn = {
        void apply(inout bit<16> v,out bit<16> old) { old=v; if (h.tcp.flags[0:0]==1) { v=v+1; } }
    };
    apply {
        tm.bypass_egress = 1w1;
        tm.ucast_egress_port = 2;
        if (fp.parser_err == 0 && h.ev.isValid() && ig.ingress_port == 1 && m.initialized == 1) {
            h.ev.alarm=0;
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
                h.ev.elapsed_us=last_us-begin_us;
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
