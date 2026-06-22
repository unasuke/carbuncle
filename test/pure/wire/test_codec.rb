# frozen_string_literal: true

require "test_helper"
require "json"

class TestWireCodec < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  GOLDEN_DIR = File.expand_path("../../support/golden_vectors", __dir__)

  def make_msg(answers: [], authority: [], additional: [], questions: nil, rcode: 0, edns: nil, tc: 0)
    questions ||= [W::Question.new(qname: "example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)]
    W::Message.new(
      header: W::Header.new(
        id: 0xabcd, qr: 1, opcode: 0, aa: 1, tc: tc, rd: 1, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: rcode,
        qd_count: questions.length, an_count: answers.length,
        ns_count: authority.length, ar_count: additional.length + (edns ? 1 : 0)
      ),
      questions: questions.freeze,
      answers: answers.freeze,
      authority: authority.freeze,
      additional: additional.freeze,
      edns: edns
    )
  end

  def assert_roundtrip(msg)
    bytes = W.encode(msg)
    decoded = W.decode(bytes)
    re_encoded = W.encode(decoded)
    assert_equal bytes, re_encoded, "roundtrip mismatch"
  end

  def test_query_minimal_roundtrip
    msg = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A])
    assert_roundtrip(msg)
  end

  def test_dnssec_records_roundtrip
    # The iterative resolver must preserve RRSIG + NSEC bytes through assemble →
    # encode → decode for the validator to find them on cache hits (ADR-043).
    # This locks the codec's behaviour in place.
    rrsig = W::DnssecRR::RRSIG.new(
      name: "example.", ttl: 60, type_covered: W::TYPE[:A], algorithm: 13,
      labels: 1, original_ttl: 60,
      expiration: 2_000_000_000, inception: 1_000_000_000,
      key_tag: 12345, signer_name: "example.", signature: "\x42".b * 64
    )
    nsec = W::DnssecRR::NSEC.new(
      name: "example.", ttl: 300, next_domain: "signed.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS], W::TYPE[:RRSIG], W::TYPE[:NSEC]].freeze
    )
    a = W::RR::A.new(name: "x.example.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)
    msg = make_msg(answers: [a, rrsig], authority: [nsec])
    decoded = W.decode(W.encode(msg))

    decoded_rrsig = decoded.answers.find { |rr| rr.is_a?(W::DnssecRR::RRSIG) }
    refute_nil decoded_rrsig, "RRSIG must survive encode→decode"
    assert_equal W::TYPE[:A], decoded_rrsig.type_covered
    assert_equal 12345, decoded_rrsig.key_tag
    assert_equal "example.", decoded_rrsig.signer_name

    decoded_nsec = decoded.authority.find { |rr| rr.is_a?(W::DnssecRR::NSEC) }
    refute_nil decoded_nsec, "NSEC must survive encode→decode"
    assert_equal "signed.example.", decoded_nsec.next_domain
    assert_includes decoded_nsec.types, W::TYPE[:SOA]

    assert_roundtrip(msg)
  end

  def test_tc_bit_roundtrips
    # The TC (truncation) flag must survive encode/decode — the iterative resolver
    # relies on msg.header.tc to trigger TCP fallback (RFC 7766, ADR-042).
    a = W::RR::A.new(name: "example.com.", ttl: 300, addr: IPAddr.new("93.184.216.34").freeze)
    msg = make_msg(answers: [a], tc: 1)
    decoded = W.decode(W.encode(msg))
    assert_equal 1, decoded.header.tc, "TC=1 must decode back to 1"
    assert_roundtrip(msg)

    decoded0 = W.decode(W.encode(make_msg(answers: [a], tc: 0)))
    assert_equal 0, decoded0.header.tc
  end

  def test_a_record_response_roundtrip
    a = W::RR::A.new(name: "example.com.", ttl: 300, addr: IPAddr.new("93.184.216.34").freeze)
    msg = make_msg(answers: [a])
    assert_roundtrip(msg)
    decoded = W.decode(W.encode(msg))
    assert_equal "93.184.216.34", decoded.answers.first.addr.to_s
  end

  def test_aaaa_record_roundtrip
    aaaa = W::RR::AAAA.new(name: "example.com.", ttl: 600, addr: IPAddr.new("2606:2800:220:1:248:1893:25c8:1946").freeze)
    msg = make_msg(answers: [aaaa])
    assert_roundtrip(msg)
  end

  def test_cname_roundtrip
    cname = W::RR::CNAME.new(name: "www.example.com.", ttl: 60, target: "example.com.")
    msg = make_msg(answers: [cname], questions: [W::Question.new(qname: "www.example.com.", qtype: W::TYPE[:CNAME], qclass: W::CLASS_IN)])
    assert_roundtrip(msg)
  end

  def test_ns_with_glue_roundtrip
    ns = W::RR::NS.new(name: "example.com.", ttl: 86400, nsdname: "a.iana-servers.net.")
    glue = W::RR::A.new(name: "a.iana-servers.net.", ttl: 86400, addr: IPAddr.new("199.43.135.53").freeze)
    msg = make_msg(authority: [ns], additional: [glue])
    assert_roundtrip(msg)
  end

  def test_soa_roundtrip
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600,
      mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 2024010100, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    msg = make_msg(authority: [soa])
    assert_roundtrip(msg)
  end

  def test_mx_roundtrip
    mx = W::RR::MX.new(name: "example.com.", ttl: 3600, preference: 10, exchange: "mail.example.com.")
    msg = make_msg(answers: [mx])
    assert_roundtrip(msg)
  end

  def test_txt_roundtrip
    txt = W::RR::TXT.new(name: "example.com.", ttl: 300, strings: ["v=spf1 -all".b].freeze)
    msg = make_msg(answers: [txt])
    assert_roundtrip(msg)
  end

  def test_srv_roundtrip
    srv = W::RR::SRV.new(name: "_ldap._tcp.example.com.", ttl: 60, priority: 0, weight: 5, port: 389, target: "ldap.example.com.")
    msg = make_msg(answers: [srv], questions: [W::Question.new(qname: "_ldap._tcp.example.com.", qtype: W::TYPE[:SRV], qclass: W::CLASS_IN)])
    assert_roundtrip(msg)
  end

  def test_ptr_roundtrip
    ptr = W::RR::PTR.new(name: "1.0.0.127.in-addr.arpa.", ttl: 3600, ptrdname: "localhost.")
    msg = make_msg(answers: [ptr], questions: [W::Question.new(qname: "1.0.0.127.in-addr.arpa.", qtype: W::TYPE[:PTR], qclass: W::CLASS_IN)])
    assert_roundtrip(msg)
  end

  def test_unknown_rr_preserved
    rdata = "\x01\x02\x03\x04".b
    unk = W::RR::Unknown.new(name: "example.com.", ttl: 60, type: 99, rdata: rdata)
    msg = make_msg(answers: [unk])
    decoded = W.decode(W.encode(msg))
    assert_instance_of W::RR::Unknown, decoded.answers.first
    assert_equal 99, decoded.answers.first.type
    assert_equal rdata, decoded.answers.first.rdata
  end

  def test_compression_pointer_decode
    # Pre-baked packet: header + 2 answers sharing same name via compression pointer.
    # Header: id=0x1111, qr=1, qd=1, an=2, ns=0, ar=0
    # Question: example.com A IN
    # Answer 1: example.com IN A 1.2.3.4 (no compression)
    # Answer 2: pointer to question's qname, A 5.6.7.8
    packet = [
      0x1111, 0x8180, 1, 2, 0, 0
    ].pack("n6")
    qname = "\x07example\x03com\x00".b
    packet << qname << [W::TYPE[:A], W::CLASS_IN].pack("nn")
    packet << "\xC0\x0C".b << [W::TYPE[:A], W::CLASS_IN, 300, 4].pack("nnNn") << "\x01\x02\x03\x04".b
    packet << "\xC0\x0C".b << [W::TYPE[:A], W::CLASS_IN, 300, 4].pack("nnNn") << "\x05\x06\x07\x08".b
    decoded = W.decode(packet)
    assert_equal 2, decoded.answers.length
    assert_equal "example.com.", decoded.answers.first.name
    assert_equal "1.2.3.4", decoded.answers.first.addr.to_s
    assert_equal "5.6.7.8", decoded.answers.last.addr.to_s
  end

  def test_truncated_packet_raises
    assert_raises(W::DecodeError) { W.decode("\x00".b * 4) }
  end

  def test_question_qname_case_preserved
    # 0x20 case randomization requires Question.qname case to survive decode
    msg = WireBuilder.query(qname: "ExAmPlE.CoM.", qtype: W::TYPE[:A])
    bytes = W.encode(msg)
    decoded = W.decode(bytes)
    assert_equal "ExAmPlE.CoM.", decoded.questions.first.qname
  end

  def test_rr_names_lowercased
    a = W::RR::A.new(name: "MIXED.Example.COM.", ttl: 60, addr: IPAddr.new("1.2.3.4").freeze)
    msg = make_msg(answers: [a])
    decoded = W.decode(W.encode(msg))
    assert_equal "mixed.example.com.", decoded.answers.first.name
  end

  def test_multi_question_decode_passes
    # qd_count=2 packet — Pure::Iterative is responsible for FORMERR, not the codec.
    questions = [
      W::Question.new(qname: "a.example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN),
      W::Question.new(qname: "b.example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    ]
    msg = W::Message.new(
      header: W::Header.new(
        id: 0x42, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 2, an_count: 0, ns_count: 0, ar_count: 0
      ),
      questions: questions.freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    bytes = W.encode(msg)
    decoded = W.decode(bytes)
    assert_equal 2, decoded.header.qd_count
    assert_equal 2, decoded.questions.length
  end

  def test_golden_vectors_round_trip
    files = Dir.glob(File.join(GOLDEN_DIR, "*.bin")).sort
    assert files.length >= 10, "expected >= 10 golden vectors, found #{files.length}"
    files.each do |bin|
      raw = File.binread(bin)
      decoded = W.decode(raw)
      expected = JSON.parse(File.read(bin.sub(/\.bin\z/, ".json")))
      assert_equal expected["header"]["id"], decoded.header.id, "id mismatch in #{File.basename(bin)}"
      assert_equal expected["header"]["qd_count"], decoded.header.qd_count, "qd_count in #{File.basename(bin)}"
      assert_equal expected["header"]["an_count"], decoded.header.an_count, "an_count in #{File.basename(bin)}"
      # Re-encode → decode round trip yields the same structural form
      reencoded = W.encode(decoded)
      again = W.decode(reencoded)
      assert_equal decoded.header.id, again.header.id
      assert_equal decoded.questions.length, again.questions.length
      assert_equal decoded.answers.length, again.answers.length
    end
  end

  def test_encode_error_on_count_mismatch
    a = W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.1.1.1").freeze)
    msg = W::Message.new(
      header: W::Header.new(
        id: 1, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 2, ns_count: 0, ar_count: 0 # claim 2 but only 1
      ),
      questions: [W::Question.new(qname: "example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
      answers: [a].freeze,
      authority: [].freeze,
      additional: [].freeze,
      edns: nil
    )
    assert_raises(W::EncodeError) { W.encode(msg) }
  end
end
