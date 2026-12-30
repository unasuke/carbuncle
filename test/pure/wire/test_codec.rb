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

  # === name compression (RFC 1035 §4.1.4, ADR-075) ===

  def a_rr(name, addr)
    W::RR::A.new(name: name, ttl: 60, addr: IPAddr.new(addr).freeze)
  end

  def question(qname, qtype = W::TYPE[:A])
    [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)]
  end

  # The size an RR takes when its owner is a pointer and its RDATA is written
  # uncompressed.
  def pointer_owned_rr_size(rr)
    2 + 10 + W::Codec.rr_type_and_rdata(rr)[1].bytesize
  end

  # The response that went out TC=1 to iOS: no EDNS, a long name, eight A
  # records. Uncompressed it was 551 bytes, over 512; compressed it is the 191
  # bytes 8.8.8.8 sends for the same answer.
  def test_long_owner_names_point_at_the_question
    qname = "1311833605-atari-embeds.googleusercontent.com."
    answers = (150..157).map { |i| a_rr(qname, "142.251.#{i}.13") }
    msg = make_msg(questions: question(qname), answers: answers)
    bytes = W.encode(msg)

    assert_equal 191, bytes.bytesize
    qname_end = 12 + W::Codec.encode_name(qname).bytesize + 4
    assert_equal "\xC0\x0C".b, bytes.byteslice(qname_end, 2), "owner is a pointer to offset 12"
    assert_equal answers, W.decode(bytes).answers
  end

  def test_a_shared_suffix_becomes_a_pointer
    msg = make_msg(answers: [a_rr("www.example.com.", "192.0.2.1")])
    bytes = W.encode(msg)

    assert_equal "\x03www\xC0\x0C".b, bytes.byteslice(12 + 13 + 4, 6)
    assert_equal "www.example.com.", W.decode(bytes).answers.first.name
  end

  def test_cname_target_is_a_pointer_target_for_the_next_owner
    cname = W::RR::CNAME.new(name: "www.example.com.", ttl: 60, target: "cdn.example.net.")
    a = a_rr("cdn.example.net.", "192.0.2.7")
    msg = make_msg(questions: question("www.example.com."), answers: [cname, a])
    bytes = W.encode(msg)

    target_at = 12 + 17 + 4 + 2 + 10
    assert_equal W::Codec.encode_name("cdn.example.net."), bytes.byteslice(target_at, 17)
    assert_equal [0xC000 | target_at].pack("n"), bytes.byteslice(target_at + 17, 2)
    assert_equal [cname, a], W.decode(bytes).answers
  end

  # SOA and MX RDATA hold compressed names, so RDLENGTH has to count the
  # compressed bytes or the record after them decodes from the wrong place.
  def test_soa_and_mx_rdlength_counts_the_compressed_rdata
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600,
      mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 2024010100, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    mx = W::RR::MX.new(name: "example.com.", ttl: 3600, preference: 10, exchange: "mail.example.com.")
    after = a_rr("mail.example.com.", "192.0.2.25")
    msg = make_msg(answers: [mx], authority: [soa], additional: [after])
    bytes = W.encode(msg)
    decoded = W.decode(bytes)

    assert_equal [mx], decoded.answers
    assert_equal [soa], decoded.authority
    assert_equal [after], decoded.additional
    # header 12 + question 13+4
    # + MX  (pointer 2 + 10 + preference 2 + "mail" 5 + pointer 2)
    # + SOA (pointer 2 + 10 + "ns" 3 + pointer 2 + "admin" 6 + pointer 2 + 20)
    # + A   (pointer to "mail.example.com." in the MX RDATA 2 + 10 + 4)
    assert_equal 12 + 17 + 21 + 45 + 16, bytes.bytesize
  end

  # RFC 2782 (SRV target), RFC 4034 §3.1.7 / §4.1.1 (RRSIG signer, NSEC next)
  # and RFC 3597 §4 (any type outside RFC 1035, HTTPS included) forbid
  # compression inside RDATA. Each RR here repeats the question name in its
  # RDATA, so a compressed RDATA would be shorter.
  def test_rdata_outside_rfc1035_types_is_never_compressed
    name = "example.com."
    https_rdata = [1].pack("n") + W::Codec.encode_name(name) # SvcPriority + TargetName
    [
      W::RR::SRV.new(name: name, ttl: 60, priority: 0, weight: 5, port: 443, target: name),
      W::DnssecRR::RRSIG.new(
        name: name, ttl: 60, type_covered: W::TYPE[:A], algorithm: 13, labels: 2, original_ttl: 60,
        expiration: 2_000_000_000, inception: 1_000_000_000, key_tag: 1, signer_name: name, signature: "\x42".b * 64
      ),
      W::DnssecRR::NSEC.new(name: name, ttl: 60, next_domain: name, types: [W::TYPE[:A]].freeze),
      W::RR::Unknown.new(name: name, ttl: 60, type: 65, rdata: https_rdata.freeze)
    ].each do |rr|
      bytes = W.encode(make_msg(questions: question(name), answers: [rr]))
      uncompressed = W::Codec.rr_type_and_rdata(rr)[1]

      assert_equal 12 + 13 + 4 + pointer_owned_rr_size(rr), bytes.bytesize, rr.class.name
      assert bytes.end_with?(uncompressed), "#{rr.class.name} RDATA must be written in full"
    end
  end

  # A 0x20-randomised question must not lend its case to the answers.
  def test_suffixes_match_case_sensitively
    msg = make_msg(questions: question("WwW.ExAmPlE.CoM."), answers: [a_rr("www.example.com.", "192.0.2.1")])
    bytes = W.encode(msg)
    decoded = W.decode(bytes)

    assert_equal 12 + 17 + 4 + 17 + 10 + 4, bytes.bytesize, "no pointer across case"
    assert_equal "WwW.ExAmPlE.CoM.", decoded.questions.first.qname
    assert_equal "www.example.com.", decoded.answers.first.name
  end

  # A pointer has 14 bits of offset; a name first written past 0x3FFF is
  # written in full every time.
  def test_names_past_the_pointer_range_are_not_pointed_at
    padding = W::RR::TXT.new(name: "example.com.", ttl: 60, strings: Array.new(70) { "x".b * 250 }.freeze)
    late = [a_rr("late.example.org.", "192.0.2.1"), a_rr("late.example.org.", "192.0.2.2")]
    msg = make_msg(questions: question("example.com.", W::TYPE[:TXT]), answers: [padding, *late])
    bytes = W.encode(msg)

    assert_operator bytes.bytesize, :>, 0x3FFF
    assert_equal 2, bytes.scan(W::Codec.encode_name("late.example.org.")).length
    assert_equal late, W.decode(bytes).answers.drop(1)
  end

  def test_compressed_encoding_is_stable_across_a_round_trip
    cname = W::RR::CNAME.new(name: "www.example.com.", ttl: 60, target: "edge.example.net.")
    ns = W::RR::NS.new(name: "example.net.", ttl: 86400, nsdname: "ns1.example.net.")
    glue = a_rr("ns1.example.net.", "192.0.2.53")
    edns = W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze)
    msg = make_msg(questions: question("www.example.com."), answers: [cname, a_rr("edge.example.net.", "192.0.2.9")],
      authority: [ns], additional: [glue], edns: edns)
    assert_roundtrip(msg)
  end
end
