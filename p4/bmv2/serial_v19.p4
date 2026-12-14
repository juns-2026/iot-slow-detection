#include <core.p4>
#include <v1model.p4>
// Private test frames only. Epoch is floor(original timestamp / 10 seconds).
header eth_t { bit<48> dst; bit<48> src; bit<16> kind; }
header event_t {
 bit<32> seq; bit<8> op; bit<16> di; bit<8> way; bit<32> prior; bit<32> fresh; bit<16> pos;
 bit<32> a; bit<32> b; bit<32> word; bit<16> chosen; bit<8> status;
}
struct headers_t { eth_t eth; event_t ev; }
struct meta_t { bit<32> j; bit<32> k; bit<32> value; bit<32> mask; }
parser Parse(packet_in pkt, out headers_t h, inout meta_t m, inout standard_metadata_t sm) {
    state start {
        pkt.extract(h.eth);
        transition select(h.eth.kind) { 16w0x88b5: read_event; default: accept; }
    }
    state read_event { pkt.extract(h.ev); transition accept; }
}
control Verify(inout headers_t h, inout meta_t m) { apply {} }
control CounterIngress(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) {

 register<bit<32>>(4096) wa;
 register<bit<32>>(4096) wb;
 register<bit<32>>(64) used;
 register<bit<32>>(1) cursor;
 apply {
  if (sm.parser_error == error.NoError && h.ev.isValid() && sm.ingress_port==1 && h.ev.di<4096 && h.ev.pos<2048 && h.ev.way<2 && h.ev.op>=1 && h.ev.op<=4) {
   sm.egress_spec=2;
   m.k=(bit<32>)h.ev.di;
   wa.read(h.ev.a,m.k); wb.read(h.ev.b,m.k);
   if (h.ev.op==2) {
    cursor.read(m.j,0);
    cursor.write(0,(m.j+1)&32w63);
    used.read(m.value,m.j);
    h.ev.word= ~m.value;
    h.ev.chosen=65535;
    h.ev.status=2;
    if (h.ev.word[0:0]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w0; h.ev.status=0; }
    else if (h.ev.word[1:1]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w1; h.ev.status=0; }
    else if (h.ev.word[2:2]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w2; h.ev.status=0; }
    else if (h.ev.word[3:3]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w3; h.ev.status=0; }
    else if (h.ev.word[4:4]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w4; h.ev.status=0; }
    else if (h.ev.word[5:5]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w5; h.ev.status=0; }
    else if (h.ev.word[6:6]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w6; h.ev.status=0; }
    else if (h.ev.word[7:7]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w7; h.ev.status=0; }
    else if (h.ev.word[8:8]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w8; h.ev.status=0; }
    else if (h.ev.word[9:9]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w9; h.ev.status=0; }
    else if (h.ev.word[10:10]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w10; h.ev.status=0; }
    else if (h.ev.word[11:11]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w11; h.ev.status=0; }
    else if (h.ev.word[12:12]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w12; h.ev.status=0; }
    else if (h.ev.word[13:13]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w13; h.ev.status=0; }
    else if (h.ev.word[14:14]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w14; h.ev.status=0; }
    else if (h.ev.word[15:15]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w15; h.ev.status=0; }
    else if (h.ev.word[16:16]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w16; h.ev.status=0; }
    else if (h.ev.word[17:17]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w17; h.ev.status=0; }
    else if (h.ev.word[18:18]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w18; h.ev.status=0; }
    else if (h.ev.word[19:19]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w19; h.ev.status=0; }
    else if (h.ev.word[20:20]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w20; h.ev.status=0; }
    else if (h.ev.word[21:21]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w21; h.ev.status=0; }
    else if (h.ev.word[22:22]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w22; h.ev.status=0; }
    else if (h.ev.word[23:23]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w23; h.ev.status=0; }
    else if (h.ev.word[24:24]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w24; h.ev.status=0; }
    else if (h.ev.word[25:25]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w25; h.ev.status=0; }
    else if (h.ev.word[26:26]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w26; h.ev.status=0; }
    else if (h.ev.word[27:27]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w27; h.ev.status=0; }
    else if (h.ev.word[28:28]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w28; h.ev.status=0; }
    else if (h.ev.word[29:29]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w29; h.ev.status=0; }
    else if (h.ev.word[30:30]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w30; h.ev.status=0; }
    else if (h.ev.word[31:31]==1) { h.ev.chosen=(bit<16>)(m.j << 5) + 16w31; h.ev.status=0; }

   } else if (h.ev.op==3 || h.ev.op==4) {
    if ((h.ev.way==0 && h.ev.a==h.ev.prior) || (h.ev.way==1 && h.ev.b==h.ev.prior)) {
     m.j=(bit<32>)h.ev.pos[10:5];
     used.read(m.value,m.j);
     h.ev.word= ~m.value;
     m.mask=32w1 << h.ev.pos[4:0];
     if (h.ev.op==3) { m.value=m.value | m.mask; }
     else { m.value=m.value & (~m.mask); }
     used.write(m.j,m.value);
     if (h.ev.way==0) { wa.write(m.k,h.ev.fresh); }
     else { wb.write(m.k,h.ev.fresh); }
    } else { h.ev.status=3; }
   }
  } else { mark_to_drop(sm); }
 }
}
control CounterEgress(inout headers_t h, inout meta_t m, inout standard_metadata_t sm) { apply {} }
control Compute(inout headers_t h, inout meta_t m) { apply {} }
control Emit(packet_out pkt, in headers_t h) { apply { pkt.emit(h.eth); pkt.emit(h.ev); } }
V1Switch(Parse(), Verify(), CounterIngress(), CounterEgress(), Compute(), Emit()) main;
