#include <core.p4>
#include <v1model.p4>
// Private test frames only. Epoch is floor(original timestamp / 10 seconds).
header eth_t { bit<48> dst; bit<48> src; bit<16> kind; }
header event_t {
    bit<32> seq; bit<32> addr; bit<32> epoch;
    bit<16> fid; bit<32> tick; bit<8> partial;
    bit<8> slot; bit<16> count; bit<8> result; bit<16> flow_slot; bit<32> until_tick;
}
struct headers_t { eth_t eth; event_t ev; }
struct meta_t { bit<32> idx; bit<96> cell; bit<32> elapsed; bit<16> value; bit<32> head; bit<32> expires; bit<48> prior; }
parser Parse(packet_in pkt, out headers_t h, inout meta_t m, inout standard_metadata_t sm) {
    state start {
        pkt.extract(h.eth);
        transition select(h.eth.kind) { 16w0x88b5: read_event; default: accept; }
    }
    state read_event { pkt.extract(h.ev); transition accept; }
}
control Verify(inout headers_t h, inout meta_t m) { apply {} }
control CounterIngress(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) {
    // 16-bit valid marker | IPv4 tag | last epoch | saturating count
    register<bit<96>>(256) sources;
    // Test-only exact directory. fid is assigned in first-seen order, not an admission decision.
    register<bit<48>>(32768) directory;
    register<bit<32>>(768) deadlines;
    register<bit<32>>(1) cursor;
    apply {
        if (sm.parser_error == error.NoError && h.ev.isValid() && sm.ingress_port == 1 && h.ev.fid < 32768 && h.ev.partial <= 1) {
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
            // Deadlines do not decrease. The next circular slot is the oldest.
            cursor.read(m.head, 32w0);
            deadlines.read(m.expires, m.head);
            directory.read(m.prior, (bit<32>)h.ev.fid);
            h.ev.flow_slot = 65535;
            h.ev.until_tick = 0;
            if (m.prior[47:16] > h.ev.tick) {
                h.ev.result = 3; // active repeat, no refresh
                h.ev.flow_slot = m.prior[15:0];
                h.ev.until_tick = m.prior[47:16];
            } else if (m.value < 2) {
                h.ev.result = 1;
            } else if (m.expires > h.ev.tick) {
                h.ev.result = 2;
            } else {
                h.ev.result = 0;
                h.ev.flow_slot = (bit<16>)m.head;
                h.ev.until_tick = h.ev.tick + 32w6 + (bit<32>)h.ev.partial;
                deadlines.write(m.head, h.ev.until_tick);
                directory.write((bit<32>)h.ev.fid, h.ev.until_tick ++ h.ev.flow_slot);
                if (m.head == 767) { m.head = 0; }
                else { m.head = m.head + 1; }
                cursor.write(32w0, m.head);
            }
            sm.egress_spec = 2;
        } else { mark_to_drop(sm); }
    }
}
control CounterEgress(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) { apply {} }
control Compute(inout headers_t h, inout meta_t m) { apply {} }
control Emit(packet_out pkt, in headers_t h) { apply { pkt.emit(h.eth); pkt.emit(h.ev); } }
V1Switch(Parse(), Verify(), CounterIngress(), CounterEgress(), Compute(), Emit()) main;
