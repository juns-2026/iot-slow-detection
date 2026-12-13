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
    Hash<bit<32>>(HashAlgorithm_t.CRC32) src_hash;
    Register<bit<96>,bit<32>>(256,96w0) sources;
    RegisterAction<bit<96>,bit<32>,bit<96>>(sources) fetch_sources = {
        void apply(inout bit<96> v, out bit<96> old) { old=v; }
    };
    bit<96> next_sources;
    RegisterAction<bit<96>,bit<32>,bit<1>>(sources) store_sources = {
        void apply(inout bit<96> v, out bit<1> done) { v=next_sources; done=1; }
    };
    Register<bit<48>,bit<32>>(32768,48w0) directory;
    RegisterAction<bit<48>,bit<32>,bit<48>>(directory) fetch_directory = {
        void apply(inout bit<48> v, out bit<48> old) { old=v; }
    };
    bit<48> next_directory;
    RegisterAction<bit<48>,bit<32>,bit<1>>(directory) store_directory = {
        void apply(inout bit<48> v, out bit<1> done) { v=next_directory; done=1; }
    };
    Register<bit<32>,bit<32>>(768,32w0) deadlines;
    RegisterAction<bit<32>,bit<32>,bit<32>>(deadlines) fetch_deadlines = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; }
    };
    bit<32> next_deadlines;
    RegisterAction<bit<32>,bit<32>,bit<1>>(deadlines) store_deadlines = {
        void apply(inout bit<32> v, out bit<1> done) { v=next_deadlines; done=1; }
    };
    Register<bit<32>,bit<32>>(1,32w0) cursor;
    RegisterAction<bit<32>,bit<32>,bit<32>>(cursor) fetch_cursor = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; }
    };
    bit<32> next_cursor;
    RegisterAction<bit<32>,bit<32>,bit<1>>(cursor) store_cursor = {
        void apply(inout bit<32> v, out bit<1> done) { v=next_cursor; done=1; }
    };
    Register<bit<32>,bit<32>>(768,32w0) owners;
    RegisterAction<bit<32>,bit<32>,bit<32>>(owners) fetch_owners = {
        void apply(inout bit<32> v, out bit<32> old) { old=v; }
    };
    bit<32> next_owners;
    RegisterAction<bit<32>,bit<32>,bit<1>>(owners) store_owners = {
        void apply(inout bit<32> v, out bit<1> done) { v=next_owners; done=1; }
    };
    Register<bit<96>,bit<32>>(768,96w0) tags;
    RegisterAction<bit<96>,bit<32>,bit<96>>(tags) fetch_tags = {
        void apply(inout bit<96> v, out bit<96> old) { old=v; }
    };
    bit<96> next_tags;
    RegisterAction<bit<96>,bit<32>,bit<1>>(tags) store_tags = {
        void apply(inout bit<96> v, out bit<1> done) { v=next_tags; done=1; }
    };
    Register<bit<208>,bit<32>>(768,208w0) stats;
    RegisterAction<bit<208>,bit<32>,bit<208>>(stats) fetch_stats = {
        void apply(inout bit<208> v, out bit<208> old) { old=v; }
    };
    bit<208> next_stats;
    RegisterAction<bit<208>,bit<32>,bit<1>>(stats) store_stats = {
        void apply(inout bit<208> v, out bit<1> done) { v=next_stats; done=1; }
    };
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
        tm.bypass_egress = 1w1;
        tm.ucast_egress_port = 2;
        if (fp.parser_err == 0 && h.ev.isValid() && ig.ingress_port == 1 && h.ev.fid < 32768 && h.ev.partial <= 1) {
            h.ev.prediction = 255;
            h.ev.alarm = 0;
            m.prior = fetch_directory.execute((bit<32>)h.ev.fid);
            if (h.ev.op == 0) {
                h.ev.addr = h.ip.src;
                m.tag = h.ip.src ++ h.tcp.sport ++ h.ip.dst ++ h.tcp.dport;
                m.pos = (bit<32>)m.prior[15:0];
                h.ev.result = 6;
                if ((h.tcp.flags & 8w18) == 8w2) {
            m.idx = src_hash.get({h.ev.addr});
            m.idx = m.idx & 32w255;
            m.cell = fetch_sources.execute(m.idx);
            m.elapsed = h.ev.epoch - m.cell[47:16];
            m.value = 0;
            if (m.cell[95:80] == 1 && m.cell[79:48] == h.ev.addr && m.elapsed < 16) {
                m.value = m.cell[15:0] >> m.elapsed[3:0];
            }
            if (m.value < 65535) { m.value = m.value + 1; }
            next_sources = 16w1 ++ h.ev.addr ++ h.ev.epoch ++ m.value; store_sources.execute(m.idx);
            h.ev.slot = m.idx[7:0];
            h.ev.count = m.value;
            // Deadlines do not decrease. The next circular slot is the oldest.
            m.head = fetch_cursor.execute(32w0);
            m.expires = fetch_deadlines.execute(m.head);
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
                next_deadlines = h.ev.until_tick; store_deadlines.execute(m.head);
                next_owners = h.ev.seq; store_owners.execute(m.head);
                next_directory = h.ev.until_tick ++ h.ev.flow_slot; store_directory.execute((bit<32>)h.ev.fid);
                if (m.head == 767) { m.head = 0; }
                else { m.head = m.head + 1; }
                next_cursor = m.head; store_cursor.execute(32w0);
            }
                }
                if (h.ev.result == 0 || m.prior[47:16] > h.ev.tick) {
                    m.saved = fetch_tags.execute(m.pos);
                    m.data = fetch_stats.execute(m.pos);
                    if (h.ev.result == 0) {
                        next_tags = m.tag; store_tags.execute(m.pos);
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
                        next_stats = m.born ++ h.stamp.now ++ m.pk ++ m.mx ++ m.sy ++ m.ak ++ m.fn; store_stats.execute(m.pos);
                    } else { h.ev.result = 7; }
                }
            } else {
                // Decision at expiry, before any new request at the same timestamp.
                h.ev.result = 5;
                m.owner = fetch_owners.execute((bit<32>)m.prior[15:0]);
                if (m.prior[47:16] == h.ev.tick && m.owner == h.ev.seq ) {
                    m.data = fetch_stats.execute((bit<32>)m.prior[15:0]);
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

        } else { dp.drop_ctl = 1; }
    }
}
control Emit(packet_out pkt, inout headers_t h, in meta_t m,
             in ingress_intrinsic_metadata_for_deparser_t dp) {
    apply { pkt.emit(h.eth); pkt.emit(h.ev); }
}
Pipeline(Parse(),Classify(),Emit(),EmptyEgressParser(),EmptyEgress(),EmptyEgressDeparser()) pipe;
Switch(pipe) main;
