# frozen_string_literal: true

require "test_helper"

class TestWireDnssecRR < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR

  def make_msg(answers: [], authority: [], questions: nil)
    questions ||= [W::Question.new(qname: "example.com.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)]
    W::Message.new(
      header: W::Header.new(
        id: 0x1234, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: questions.length, an_count: answers.length,
        ns_count: authority.length, ar_count: 0
      ),
      questions: questions.freeze, answers: answers.freeze,
      authority: authority.freeze, additional: [].freeze, edns: nil
    )
  end

  def assert_roundtrip(answers: [], authority: [])
    msg = make_msg(answers: answers, authority: authority)
    bytes = W.encode(msg)
    decoded = W.decode(bytes)
    re = W.encode(decoded)
    assert_equal bytes, re, "wire roundtrip mismatch"
    decoded
  end

  def test_dnskey_roundtrip_and_decode
    dnskey = D::DNSKEY.new(
      name: "example.com.", ttl: 3600, flags: 257, protocol: 3,
      algorithm: 13, public_key: ("\x01\x02\x03\x04".b * 8)
    )
    decoded = assert_roundtrip(answers: [dnskey])
    rr = decoded.answers.first
    assert_instance_of D::DNSKEY, rr
    assert_equal 257, rr.flags
    assert_equal 13, rr.algorithm
  end

  def test_key_tag_known_value
    dnskey = D::DNSKEY.new(
      name: "example.com.", ttl: 3600, flags: 257, protocol: 3,
      algorithm: 13, public_key: "\x01\x02\x03\x04".b
    )
    # rdata = 01 01 03 0D 01 02 03 04: even*256 = 2048, odd sum = 20 => 2068
    assert_equal 2068, D.key_tag(dnskey)
  end

  def test_rrsig_roundtrip
    rrsig = D::RRSIG.new(
      name: "example.com.", ttl: 3600, type_covered: W::TYPE[:A], algorithm: 13,
      labels: 2, original_ttl: 300, expiration: 1_700_000_000, inception: 1_699_000_000,
      key_tag: 2068, signer_name: "example.com.", signature: ("\xaa".b * 64)
    )
    decoded = assert_roundtrip(answers: [rrsig])
    rr = decoded.answers.first
    assert_instance_of D::RRSIG, rr
    assert_equal W::TYPE[:A], rr.type_covered
    assert_equal "example.com.", rr.signer_name
    assert_equal 64, rr.signature.bytesize
  end

  def test_nsec_roundtrip_and_types
    nsec = D::NSEC.new(
      name: "example.com.", ttl: 3600, next_domain: "z.example.com.",
      types: [W::TYPE[:A], W::TYPE[:NS], W::TYPE[:SOA], W::TYPE[:AAAA], W::TYPE[:RRSIG], W::TYPE[:NSEC], W::TYPE[:DNSKEY]].sort.freeze
    )
    decoded = assert_roundtrip(authority: [nsec])
    rr = decoded.authority.first
    assert_instance_of D::NSEC, rr
    assert_equal nsec.types.sort, rr.types.sort
    assert_equal "z.example.com.", rr.next_domain
  end

  def test_nsec3_roundtrip
    nsec3 = D::NSEC3.new(
      name: "abcdef.example.com.", ttl: 3600, hash_algorithm: 1, flags: 0,
      iterations: 10, salt: "\xde\xad".b, next_hashed_owner: ("\x11".b * 20),
      types: [W::TYPE[:A], W::TYPE[:RRSIG]].freeze
    )
    decoded = assert_roundtrip(authority: [nsec3])
    rr = decoded.authority.first
    assert_instance_of D::NSEC3, rr
    assert_equal 10, rr.iterations
    assert_equal "\xde\xad".b, rr.salt
    assert_equal 20, rr.next_hashed_owner.bytesize
  end

  def test_ds_roundtrip
    ds = D::DS.new(
      name: "example.com.", ttl: 3600, key_tag: 2068, algorithm: 13,
      digest_type: 2, digest: ("\xcc".b * 32)
    )
    decoded = assert_roundtrip(authority: [ds])
    rr = decoded.authority.first
    assert_instance_of D::DS, rr
    assert_equal 2, rr.digest_type
    assert_equal 32, rr.digest.bytesize
  end

  def test_type_bitmap_multi_window
    types = [W::TYPE[:A], W::TYPE[:AAAA], 300, 511].sort
    bytes = D.encode_type_bitmap(types)
    assert_equal types, D.parse_type_bitmap(bytes)
  end

  def test_empty_type_bitmap
    assert_equal [], D.parse_type_bitmap("".b)
    assert_equal "".b, D.encode_type_bitmap([])
  end

  C = Carbuncle::Resolver::Pure::Wire::Codec

  def test_canonical_rdata_downcases_ns_name
    ns = W::RR::NS.new(name: "example.com.", ttl: 300, nsdname: "ns.Example.COM.")
    expected = "\x02ns\x07example\x03com\x00".b
    assert_equal expected, C.canonical_rdata(ns)
  end

  def test_canonical_rdata_does_not_downcase_nsec_next_domain
    # RFC 6840 §5.1: NSEC next domain name is NOT downcased.
    nsec = D::NSEC.new(name: "example.com.", ttl: 300, next_domain: "Z.Example.COM.", types: [W::TYPE[:A]].freeze)
    rdata = C.canonical_rdata(nsec)
    assert rdata.start_with?("\x01Z\x07Example\x03COM\x00".b), "next domain must keep original case, got #{rdata.inspect}"
  end

  def test_canonical_rdata_downcases_rrsig_signer
    # RFC 6840 §5.1: RRSIG signer name IS downcased.
    rrsig = D::RRSIG.new(
      name: "example.com.", ttl: 300, type_covered: W::TYPE[:A], algorithm: 13,
      labels: 2, original_ttl: 300, expiration: 100, inception: 50,
      key_tag: 1234, signer_name: "Example.COM.", signature: "\xaa".b * 8
    )
    rdata = C.canonical_rdata(rrsig)
    assert rdata[18..].start_with?("\x07example\x03com\x00".b), "signer must be downcased, got #{rdata[18..].inspect}"
  end

  def test_canonical_rdata_a_record
    a = W::RR::A.new(name: "example.com.", ttl: 300, addr: IPAddr.new("93.184.216.34"))
    assert_equal "\x5d\xb8\xd8\x22".b, C.canonical_rdata(a)
  end
end
