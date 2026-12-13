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
    bit<8> op; bit<16> pk; bit<16> mx; bit<64> ns;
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
struct meta_t { bit<32> idx; bit<96> cell; bit<32> elapsed; bit<16> value; bit<32> head; bit<32> expires; bit<48> prior; bit<32> owner; bit<64> gaps;
    bit<32> pos; bit<96> tag; bit<96> saved; bit<208> data;
    bit<64> born; bit<16> pk; bit<16> mx; bit<16> sy; bit<16> ak; bit<16> fn; }

parser Parse(packet_in pkt, out headers_t h, out meta_t m, out ingress_intrinsic_metadata_t ig) {
    TofinoIngressParser() native_parser;
    state start { native_parser.apply(pkt,ig); transition ethernet; }
    state ethernet {
        pkt.extract(h.eth);
        transition select(h.eth.kind) { 16w0x88b5: read_event; default: accept; }
    }
    state read_event {
        pkt.extract(h.ev);
        transition select(h.ev.op) { 0: read_data; default: accept; }
    }
    state read_data {
        pkt.extract(h.stamp);
        pkt.extract(h.ip);
        pkt.extract(h.tcp);
        transition accept;
    }
}

control Classify(inout headers_t h, inout meta_t m, in ingress_intrinsic_metadata_t ig,
    in ingress_intrinsic_metadata_from_parser_t fp,
    inout ingress_intrinsic_metadata_for_deparser_t dp,
    inout ingress_intrinsic_metadata_for_tm_t tm) {

    Register<bit<32>,bit<16>>(32768,32w0) reg_expiry;
    RegisterAction<bit<32>,bit<16>,bit<32>>(reg_expiry) swap_expiry = {
        void apply(inout bit<32> val,out bit<32> prev) {
            prev=val;
            if (h.ev.partial == 1) { val=h.ev.until_tick; }
        }
    };

    Register<bit<16>,bit<16>>(32768,16w0) reg_position;
    RegisterAction<bit<16>,bit<16>,bit<16>>(reg_position) swap_position = {
        void apply(inout bit<16> val,out bit<16> prev) {
            prev=val;
            if (h.ev.partial == 1) { val=h.ev.flow_slot; }
        }
    };
    apply {
        tm.bypass_egress = 1w1;
        tm.ucast_egress_port = 2;
        if (fp.parser_err == 0 && h.ev.isValid() && ig.ingress_port == 1 && h.ev.fid < 32768) {
            h.ev.tick=swap_expiry.execute(h.ev.fid);
            h.ev.pk=swap_position.execute(h.ev.fid);
        } else { dp.drop_ctl = 1; }
    }
}
control Emit(packet_out pkt, inout headers_t h, in meta_t m,
             in ingress_intrinsic_metadata_for_deparser_t dp) {
    apply { pkt.emit(h.eth); pkt.emit(h.ev); }
}
Pipeline(Parse(),Classify(),Emit(),EmptyEgressParser(),EmptyEgress(),EmptyEgressDeparser()) pipe;
Switch(pipe) main;
