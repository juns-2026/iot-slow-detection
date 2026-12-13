#include <core.p4>
#include <v1model.p4>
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
parser Parse(packet_in pkt, out headers_t h, inout meta_t m, inout standard_metadata_t sm) {
    state start {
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
control Verify(inout headers_t h, inout meta_t m) { apply {} }
control Classify(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) {
    // 16-bit valid marker | IPv4 tag | last epoch | saturating count
    register<bit<96>>(256) sources;
    // Test-only exact directory. fid is assigned in first-seen order, not an admission decision.
    register<bit<48>>(32768) directory;
    register<bit<32>>(768) deadlines;
    register<bit<32>>(1) cursor;
    register<bit<32>>(768) owners;
    // 96-bit directed TCP key and 208-bit prefix accumulator.
    register<bit<96>>(768) tags;
    register<bit<208>>(768) stats;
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

    apply {
        if (sm.parser_error == error.NoError && h.ev.isValid() && sm.ingress_port == 1 && h.ev.fid < 32768 && h.ev.partial <= 1) {
            h.ev.prediction = 255;
            h.ev.alarm = 0;
            directory.read(m.prior, (bit<32>)h.ev.fid);
            if (h.ev.op == 0) {
                h.ev.addr = h.ip.src;
                m.tag = h.ip.src ++ h.tcp.sport ++ h.ip.dst ++ h.tcp.dport;
                m.pos = (bit<32>)m.prior[15:0];
                h.ev.result = 6;
                if ((h.tcp.flags & 8w18) == 8w2) {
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
                m.pos = m.head;
                deadlines.write(m.head, h.ev.until_tick);
                owners.write(m.head, h.ev.seq);
                directory.write((bit<32>)h.ev.fid, h.ev.until_tick ++ h.ev.flow_slot);
                if (m.head == 767) { m.head = 0; }
                else { m.head = m.head + 1; }
                cursor.write(32w0, m.head);
            }
                }
                if (h.ev.result == 0 || m.prior[47:16] > h.ev.tick) {
                    tags.read(m.saved,m.pos);
                    stats.read(m.data,m.pos);
                    if (h.ev.result == 0) {
                        tags.write(m.pos,m.tag);
                        m.data = h.stamp.now ++ 144w0;
                    }
                    if (h.ev.result == 0 || m.saved == m.tag) {
                        m.pk = m.data[79:64] + 1;
                        m.mx = m.data[63:48];
                        if (h.stamp.wire > m.mx) { m.mx = h.stamp.wire; }
                        m.sy = m.data[47:32] + (bit<16>)h.tcp.flags[1:1];
                        m.ak = m.data[31:16] + (bit<16>)h.tcp.flags[4:4];
                        m.fn = m.data[15:0] + (bit<16>)h.tcp.flags[0:0];
                        m.born = m.data[207:144];
                        stats.write(m.pos,m.born ++ h.stamp.now ++ m.pk ++ m.mx ++ m.sy ++ m.ak ++ m.fn);
                    } else { h.ev.result = 7; }
                }
            } else {
                // Decision at expiry, before any new request at the same timestamp.
                h.ev.result = 5;
                owners.read(m.owner, (bit<32>)m.prior[15:0]);
                if (m.prior[47:16] == h.ev.tick && m.owner == h.ev.seq ) {
                    stats.read(m.data,(bit<32>)m.prior[15:0]);
                    h.ev.pk = m.data[79:64];
                    h.ev.mx = m.data[63:48];
                    h.ev.ns = m.data[143:80] - m.data[207:144];
                    h.ev.sy = m.data[47:32];
                    h.ev.ak = m.data[31:16];
                    h.ev.fn = m.data[15:0];
                    h.ev.result = 4;
                    m.gaps = (bit<64>)h.ev.pk - 64w1;
                    if (h.ev.pk <= 18) { h.ev.packets = 0; }
                    else { h.ev.packets = 1; }
                    if (h.ev.mx <= 245) { h.ev.maximum = 0; }
                    else if (h.ev.mx <= 255) { h.ev.maximum = 1; }
                    else { h.ev.maximum = 2; }
                    if (h.ev.ns <= 64w17545001) { h.ev.duration = 0; }
                    else if (h.ev.ns <= 64w56117501) { h.ev.duration = 1; }
                    else if (h.ev.ns <= 64w2937711232) { h.ev.duration = 2; }
                    else if (h.ev.ns <= 64w3020577663) { h.ev.duration = 3; }
                    else if (h.ev.ns <= 64w3030318720) { h.ev.duration = 4; }
                    else { h.ev.duration = 5; }
                    if (h.ev.pk == 1 || h.ev.ns == 0) { h.ev.iat = 0; }
                    else if ((h.ev.ns << 16) <= (m.gaps * 64w663887904000)) { h.ev.iat = 1; }
                    else if ((h.ev.ns << 16) <= (m.gaps * 64w808099872000)) { h.ev.iat = 2; }
                    else if ((h.ev.ns << 16) <= (m.gaps * 64w3475516032000)) { h.ev.iat = 3; }
                    else if ((h.ev.ns << 16) < (m.gaps * 64w97190424576000)) { h.ev.iat = 4; }
                    else if ((h.ev.ns << 16) < (m.gaps * 64w232988336128000)) { h.ev.iat = 5; }
                    else { h.ev.iat = 6; }
                    if (h.ev.sy <= 3) { h.ev.syn = 0; }
                    else { h.ev.syn = 1; }
                    if (h.ev.ak <= 0) { h.ev.ack = 0; }
                    else if (h.ev.ak <= 2) { h.ev.ack = 1; }
                    else if (h.ev.ak <= 8) { h.ev.ack = 2; }
                    else { h.ev.ack = 3; }
                    if (h.ev.fn <= 0) { h.ev.fin = 0; }
                    else if (h.ev.fn <= 1) { h.ev.fin = 1; }
                    else { h.ev.fin = 2; }
                    dt.apply();
                    h.ev.alarm = h.ev.prediction;
                }
            }
            sm.egress_spec = 2;
        } else { mark_to_drop(sm); }
    }
}
control CounterEgress(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) { apply {} }
control Compute(inout headers_t h, inout meta_t m) { apply {} }
control Emit(packet_out pkt, in headers_t h) { apply { pkt.emit(h.eth); pkt.emit(h.ev); } }
V1Switch(Parse(), Verify(), Classify(), CounterEgress(), Compute(), Emit()) main;
