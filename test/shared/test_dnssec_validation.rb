# frozen_string_literal: true

require "test_helper"
require "dnssec_signer"

# Drives the engine-agnostic DNSSEC 2nd-pass (Shared::DnssecValidation) over a
# signed root -> example. hierarchy, with a stub resolve_message serving the
# DS/DNSKEY fetches as Wire::Messages and the real validate_rrset as verify.
class TestSharedDnssecValidation < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  DNS = Carbuncle::Resolver::Pure::DNSSEC
  DV = Carbuncle::Resolver::Shared::DnssecValidation
  NOW = DnssecSigner::NOW

  def setup
    @root = DnssecSigner::Zone.new(".")
    @example = DnssecSigner::Zone.new("example.")
    @ds_example = @root.sign_rrset("example.", W::TYPE[:DS], [@example.ds])
    @anchors = Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor::Anchors.new(
      by_zone: {"." => {dnskeys: [@root.ksk_dnskey].freeze, ds: [].freeze}}.freeze
    )
    @fetches = {
      [".", W::TYPE[:DNSKEY]] => msg([@root.dnskey_rrset]),
      ["example.", W::TYPE[:DS]] => msg([@ds_example]),
      ["example.", W::TYPE[:DNSKEY]] => msg([@example.dnskey_rrset])
    }
    @resolve = ->(name, type) { @fetches.fetch([name, type]) { flunk "unexpected fetch #{name} #{type}" } }
    @verify = ->(canonical, rrsig, keys) { DNS.validate_rrset(canonical, rrsig, keys, NOW) }
  end

  # Wrap RRsets into a NOERROR Wire::Message (answers = rrs + rrsigs).
  def msg(rrsets, rcode: W::RCODE[:noerror], authority: [])
    answers = rrsets.flat_map { |rs| rs.rrs + rs.rrsigs }
    auth = authority.flat_map { |rs| rs.rrs + rs.rrsigs }
    W::Message.new(
      header: W::Header.new(id: 1, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: rcode,
        qd_count: 1, an_count: answers.length, ns_count: auth.length, ar_count: 0),
      questions: [W::Question.new(qname: "www.example.", qtype: W::TYPE[:A], qclass: 1)].freeze,
      answers: answers.freeze, authority: auth.freeze, additional: [].freeze, edns: nil
    )
  end

  def client_query(do_flag: true, cd: 0)
    edns = do_flag ? W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze) : nil
    W::Message.new(
      header: W::Header.new(id: 1, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: cd, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0),
      questions: [W::Question.new(qname: "www.example.", qtype: W::TYPE[:A], qclass: 1)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end

  def a_answer(addr: "192.0.2.7")
    rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new(addr))]
    @example.sign_rrset("www.example.", W::TYPE[:A], rrs)
  end

  def validate_resp(response, query: client_query)
    DV.validate(response: response, client_query: query, trust_anchors: @anchors,
      now: NOW, limits: Carbuncle::Resolver::Shared::LIMITS_V0,
      resolve_message: @resolve, verify: @verify)
  end

  def test_secure_positive_sets_ad
    result = validate_resp(msg([a_answer]))
    assert_equal :secure, result.dnssec_state
    assert_equal 1, result.ad
    refute result.servfail?
  end

  def test_no_ad_when_client_did_not_signal_do
    result = validate_resp(msg([a_answer]), query: client_query(do_flag: false))
    assert_equal :secure, result.dnssec_state
    assert_equal 0, result.ad
  end

  def test_bogus_tampered_answer_fails_closed
    ans = a_answer
    bad = ans.rrsigs.first.with(signature: flip(ans.rrsigs.first.signature))
    result = validate_resp(msg([ans.with(rrsigs: [bad].freeze)]))
    assert_equal :bogus, result.dnssec_state
    assert result.servfail?
    assert_equal 6, DNS::EDE.parse(result.ede_options.first).first # DNSSEC Bogus
  end

  def test_unsigned_answer_is_insecure
    rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new("192.0.2.7"))]
    unsigned = DNS::Chain::RRSet.new(owner: "www.example.", type: W::TYPE[:A], rrs: rrs.freeze, rrsigs: [].freeze)
    result = validate_resp(msg([unsigned]))
    assert_equal :insecure, result.dnssec_state
    assert_equal 0, result.ad
    refute result.servfail?
  end

  def test_cd_passthrough_indeterminate
    result = validate_resp(msg([a_answer]), query: client_query(cd: 1))
    assert_equal :indeterminate, result.dnssec_state
    assert_equal 0, result.ad
  end

  def test_secure_nxdomain
    apex = D::NSEC.new(name: "example.", ttl: 3600, next_domain: "a.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS], W::TYPE[:RRSIG], W::TYPE[:NSEC], W::TYPE[:DNSKEY]].freeze)
    cover = D::NSEC.new(name: "a.example.", ttl: 3600, next_domain: "z.example.",
      types: [W::TYPE[:A], W::TYPE[:RRSIG], W::TYPE[:NSEC]].freeze)
    d1 = @example.sign_rrset("example.", W::TYPE[:NSEC], [apex])
    d2 = @example.sign_rrset("a.example.", W::TYPE[:NSEC], [cover])
    response = msg([], rcode: W::RCODE[:nxdomain], authority: [d1, d2])
    result = validate_resp(response)
    assert_equal :secure, result.dnssec_state
  end

  def flip(bytes)
    out = bytes.dup
    out.setbyte(out.bytesize - 1, out.getbyte(out.bytesize - 1) ^ 0x01)
    out
  end
end
