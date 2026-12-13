#include <core.p4>
#include <v1model.p4>
// Private test frames only. Epoch is floor(original timestamp / 10 seconds).
header eth_t { bit<48> dst; bit<48> src; bit<16> kind; }
header event_t {
    bit<32> seq; bit<32> addr; bit<32> epoch;
    bit<8> slot; bit<16> count; bit<8> admitted;
}
struct headers_t { eth_t eth; event_t ev; }
struct meta_t { bit<32> idx; bit<96> cell; bit<32> elapsed; bit<16> value; }
parser Parse(packet_in pkt, out headers_t h, inout meta_t m, inout standard_metadata_t sm) {
    state start {
        pkt.extract(h.eth);
        transition select(h.eth.kind) { 16w0x88b5: read_event; default: reject; }
    }
    state read_event { pkt.extract(h.ev); transition accept; }
}
control Verify(inout headers_t h, inout meta_t m) { apply {} }
control CounterIngress(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) {
    // 16-bit valid marker | IPv4 tag | last epoch | saturating count
    register<bit<96>>(256) sources;
    apply {
        if (sm.parser_error == error.NoError && h.ev.isValid() && sm.ingress_port == 1) {
            hash(m.idx, HashAlgorithm.crc32, 32w0, { h.ev.addr }, 32w256);
            sources.read(m.cell, m.idx);
            m.elapsed = h.ev.epoch - m.cell[47:16];
            m.value = 0;
            if (m.cell[95:80] == 1 && m.cell[79:48] == h.ev.addr && m.elapsed < 16) {
                m.value = m.cell[15:0] >> m.elapsed[3:0];
            }
            if (m.value < 65535) { m.value = m.value + 1; }
            sources.write(m.idx, 16w1 ++ h.ev.addr ++ h.ev.epoch ++ m.value);
            h.ev.slot = m.idx[7:0];
            h.ev.count = m.value;
            h.ev.admitted = 0;
            if (m.value >= 2) { h.ev.admitted = 1; }
            sm.egress_spec = 2;
        } else { mark_to_drop(sm); }
    }
}
control CounterEgress(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) { apply {} }
control Compute(inout headers_t h, inout meta_t m) { apply {} }
control Emit(packet_out pkt, in headers_t h) { apply { pkt.emit(h.eth); pkt.emit(h.ev); } }
V1Switch(Parse(), Verify(), CounterIngress(), CounterEgress(), Compute(), Emit()) main;
