# frozen_string_literal: true

# Generates 10+ golden vector .bin/.json pairs into test/support/golden_vectors/.
# Run with: bundle exec ruby test/support/golden_vector_generator.rb
require_relative "../test_helper"
require "json"

W = Carbuncle::Resolver::Pure::Wire
OUT = File.expand_path("golden_vectors", __dir__)

def hdr(id:, qr:, qd:, an:, ns:, ar:, rcode: 0, aa: 0, rd: 1, ra: 1)
  W::Header.new(
    id: id, qr: qr, opcode: 0, aa: aa, tc: 0, rd: rd, ra: ra,
    z: 0, ad: 0, cd: 0, rcode: rcode,
    qd_count: qd, an_count: an, ns_count: ns, ar_count: ar
  )
end

def msg(name, message)
  bin = W.encode(message)
  File.binwrite("#{OUT}/#{name}.bin", bin)
  File.write("#{OUT}/#{name}.json", JSON.pretty_generate(to_h(W.decode(bin))) + "\n")
end

def to_h(m)
  {
    header: m.header.to_h,
    questions: m.questions.map(&:to_h),
    answers: m.answers.map { |rr| rr_h(rr) },
    authority: m.authority.map { |rr| rr_h(rr) },
    additional: m.additional.map { |rr| rr_h(rr) },
    edns: m.edns&.to_h
  }
end

def rr_h(rr)
  base = {class: rr.class.name.split("::").last, name: rr.name, ttl: rr.ttl}
  rr.to_h.each do |k, v|
    next if k == :name || k == :ttl
    base[k] = (v.is_a?(IPAddr) ? v.to_s : v)
  end
  base
end

# 1. Query for example.com A
q1 = W::Message.new(
  header: hdr(id: 0x0001, qr: 0, qd: 1, an: 0, ns: 0, ar: 0, ra: 0),
  questions: [W::Question.new(qname: "example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
  answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
)
msg("01_query_a", q1)

# 2. NOERROR response with A
ans = W::RR::A.new(name: "example.com.", ttl: 300, addr: IPAddr.new("93.184.216.34").freeze)
r2 = W::Message.new(
  header: hdr(id: 0x0002, qr: 1, qd: 1, an: 1, ns: 0, ar: 0, aa: 1),
  questions: [W::Question.new(qname: "example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
  answers: [ans].freeze, authority: [].freeze, additional: [].freeze, edns: nil
)
msg("02_response_a", r2)

# 3. AAAA response
aaaa = W::RR::AAAA.new(name: "example.com.", ttl: 300, addr: IPAddr.new("2606:2800:220:1:248:1893:25c8:1946").freeze)
r3 = W::Message.new(
  header: hdr(id: 0x0003, qr: 1, qd: 1, an: 1, ns: 0, ar: 0, aa: 1),
  questions: [W::Question.new(qname: "example.com.", qtype: W::TYPE[:AAAA], qclass: W::CLASS_IN)].freeze,
  answers: [aaaa].freeze, authority: [].freeze, additional: [].freeze, edns: nil
)
msg("03_response_aaaa", r3)

# 4. CNAME chain
cname = W::RR::CNAME.new(name: "www.example.com.", ttl: 60, target: "example.com.")
r4 = W::Message.new(
  header: hdr(id: 0x0004, qr: 1, qd: 1, an: 2, ns: 0, ar: 0, aa: 1),
  questions: [W::Question.new(qname: "www.example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
  answers: [cname, W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.2.3.4").freeze)].freeze,
  authority: [].freeze, additional: [].freeze, edns: nil
)
msg("04_response_cname", r4)

# 5. NS referral
ns = W::RR::NS.new(name: "com.", ttl: 86400, nsdname: "a.gtld-servers.net.")
glue = W::RR::A.new(name: "a.gtld-servers.net.", ttl: 86400, addr: IPAddr.new("192.5.6.30").freeze)
r5 = W::Message.new(
  header: hdr(id: 0x0005, qr: 1, qd: 1, an: 0, ns: 1, ar: 1, aa: 0),
  questions: [W::Question.new(qname: "example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
  answers: [].freeze, authority: [ns].freeze, additional: [glue].freeze, edns: nil
)
msg("05_referral_com", r5)

# 6. SOA negative
soa = W::RR::SOA.new(
  name: "example.com.", ttl: 3600,
  mname: "ns.example.com.", rname: "admin.example.com.",
  serial: 2024010100, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
)
r6 = W::Message.new(
  header: hdr(id: 0x0006, qr: 1, qd: 1, an: 0, ns: 1, ar: 0, rcode: W::RCODE[:nxdomain], aa: 1),
  questions: [W::Question.new(qname: "missing.example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
  answers: [].freeze, authority: [soa].freeze, additional: [].freeze, edns: nil
)
msg("06_nxdomain_soa", r6)

# 7. MX
mx = W::RR::MX.new(name: "example.com.", ttl: 3600, preference: 10, exchange: "mail.example.com.")
r7 = W::Message.new(
  header: hdr(id: 0x0007, qr: 1, qd: 1, an: 1, ns: 0, ar: 0, aa: 1),
  questions: [W::Question.new(qname: "example.com.", qtype: W::TYPE[:MX], qclass: W::CLASS_IN)].freeze,
  answers: [mx].freeze, authority: [].freeze, additional: [].freeze, edns: nil
)
msg("07_response_mx", r7)

# 8. TXT
txt = W::RR::TXT.new(name: "example.com.", ttl: 300, strings: ["v=spf1 -all".b].freeze)
r8 = W::Message.new(
  header: hdr(id: 0x0008, qr: 1, qd: 1, an: 1, ns: 0, ar: 0, aa: 1),
  questions: [W::Question.new(qname: "example.com.", qtype: W::TYPE[:TXT], qclass: W::CLASS_IN)].freeze,
  answers: [txt].freeze, authority: [].freeze, additional: [].freeze, edns: nil
)
msg("08_response_txt", r8)

# 9. SRV
srv = W::RR::SRV.new(name: "_ldap._tcp.example.com.", ttl: 60, priority: 0, weight: 5, port: 389, target: "ldap.example.com.")
r9 = W::Message.new(
  header: hdr(id: 0x0009, qr: 1, qd: 1, an: 1, ns: 0, ar: 0, aa: 1),
  questions: [W::Question.new(qname: "_ldap._tcp.example.com.", qtype: W::TYPE[:SRV], qclass: W::CLASS_IN)].freeze,
  answers: [srv].freeze, authority: [].freeze, additional: [].freeze, edns: nil
)
msg("09_response_srv", r9)

# 10. EDNS-enabled query
edns = W::Edns.new(udp_size: 4096, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze)
q10 = W::Message.new(
  header: hdr(id: 0x000A, qr: 0, qd: 1, an: 0, ns: 0, ar: 1, ra: 0),
  questions: [W::Question.new(qname: "example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
  answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
)
msg("10_query_edns", q10)

# 11. Unknown RR type
unk = W::RR::Unknown.new(name: "example.com.", ttl: 60, type: 65535, rdata: "\x00\x01\x02\x03".b)
r11 = W::Message.new(
  header: hdr(id: 0x000B, qr: 1, qd: 1, an: 1, ns: 0, ar: 0, aa: 1),
  questions: [W::Question.new(qname: "example.com.", qtype: 65535, qclass: W::CLASS_IN)].freeze,
  answers: [unk].freeze, authority: [].freeze, additional: [].freeze, edns: nil
)
msg("11_unknown_rr", r11)

puts "wrote #{Dir["#{OUT}/*.bin"].length} vectors"
