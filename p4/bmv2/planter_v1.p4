#include <core.p4>
#include <v1model.p4>
header eth_t { bit<48> dst; bit<48> src; bit<16> kind; }
header bins_t {
    bit<32> seq;
    bit<8> packets; bit<8> maximum; bit<8> duration; bit<8> iat;
    bit<8> syn; bit<8> ack; bit<8> fin; bit<8> prediction;
}
struct headers_t { eth_t eth; bins_t bins; }
struct meta_t { bit<8> unused; }
parser ParseBins(packet_in pkt, out headers_t h, inout meta_t m, inout standard_metadata_t sm) {
    state start {
        pkt.extract(h.eth);
        transition select(h.eth.kind) { 16w0x88b5: read_bins; default: accept; }
    }
    state read_bins { pkt.extract(h.bins); transition accept; }
}
control VerifyBins(inout headers_t h, inout meta_t m) { apply {} }
control Classify(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) {
    action vote(bit<8> label) { h.bins.prediction = label; }
    table dt {
        key = {
            h.bins.packets : exact;
            h.bins.maximum : exact;
            h.bins.duration : exact;
            h.bins.iat : exact;
            h.bins.syn : exact;
            h.bins.ack : exact;
            h.bins.fin : exact;
        }
        actions = { vote; NoAction; }
        size = 8192;
        const default_action = NoAction();
    }
    apply {
        if (sm.parser_error == error.NoError && h.bins.isValid() && sm.ingress_port == 1) {
            h.bins.prediction = 255;
            dt.apply();
            sm.egress_spec = 2;
        } else { mark_to_drop(sm); }
    }
}
control OutputBins(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) { apply {} }
control ComputeBins(inout headers_t h, inout meta_t m) { apply {} }
control EmitBins(packet_out pkt, in headers_t h) { apply { pkt.emit(h.eth); pkt.emit(h.bins); } }
V1Switch(ParseBins(), VerifyBins(), Classify(), OutputBins(), ComputeBins(), EmitBins()) main;
