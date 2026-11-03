# frozen_string_literal: true

require "test_helper"
require "dnssec_signer"

# A long CNAME chain through unsigned zones under a signed TLD — the shape of
# lightsail.aws.amazon.com (7 CNAMEs through amazon.com, lightsail-lbr.com and
# amazonaws.com, none of them signed under the signed com.). Every hop is
# validated (ADR-068) and every unsigned hop proves its zone unsigned from the
# root down (ADR-067). Those proofs repeat the same root DNSKEY, TLD DS and
# DNSKEY, and DS-absence checks; counted each time against the
# resolution-wide dnssec_max_sig_verify they exhausted it, and the name was
# SERVFAIL (bogus, sig_verify_exceeded). A verification already run within
# the same resolution is reused and does not count again.
class TestDnssecLongChain < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  DNS = Carbuncle::Resolver::Pure::DNSSEC
  DV = Carbuncle::Resolver::Shared::DnssecValidation
  LIMITS = Carbuncle::Resolver::Shared::LIMITS_V0
  T = W::TYPE
  NOW = DnssecSigner::NOW

  # 8 CNAMEs alternating between the two unsigned zones, then the A record:
  # 9 RRsets to validate. Without reuse each costs 4 verifications (root
  # DNSKEY, example. DS, example. DNSKEY, the DS-absence NSEC), 36 in all.
  HOPS = %w[h0.a.example. h1.b.example. h2.a.example. h3.b.example. h4.a.example.
    h5.b.example. h6.a.example. h7.b.example. h8.a.example.].freeze

  def setup
    @root = DnssecSigner::Zone.new(".")
    @example = DnssecSigner::Zone.new("example.")
    @anchors = DNS::TrustAnchor::Anchors.new(
      by_zone: {"." => {dnskeys: [@root.ksk_dnskey].freeze, ds: [].freeze}}.freeze
    )
    @fetches = {
      [".", T[:DNSKEY]] => response(qname: ".", answers: [@root.dnskey_rrset]),
      ["example.", T[:DS]] => response(qname: "example.", answers: [@root.sign_rrset("example.", T[:DS], [@example.ds])]),
      ["example.", T[:DNSKEY]] => response(qname: "example.", answers: [@example.dnskey_rrset])
    }
    # a.example. and b.example. are delegations with no DS: unsigned.
    %w[a.example. b.example.].each do |cut|
      nsec = D::NSEC.new(name: cut, ttl: 300, next_domain: "z#{cut}", types: [T[:NS], T[:RRSIG], T[:NSEC]].freeze)
      @fetches[[cut, T[:DS]]] = response(qname: cut, authority: [@example.sign_rrset(cut, T[:NSEC], [nsec])])
    end
    @resolve = ->(name, type) { @fetches.fetch([name, type]) { flunk "unexpected fetch #{name} #{type}" } }
    @verified = 0
    @verify = lambda do |canonical, rrsig, keys|
      @verified += 1
      DNS.validate_rrset(canonical, rrsig, keys, NOW)
    end
  end

  def test_a_long_chain_through_unsigned_zones_is_insecure_not_bogus
    result = validate(chain_response, LIMITS)
    assert_equal :insecure, result.dnssec_state, "reason: #{result.reason.inspect}"
    refute result.servfail
    assert_equal 0, result.ad
  end

  def test_each_distinct_verification_runs_once
    validate(chain_response, LIMITS)
    # root DNSKEY, example. DS, example. DNSKEY, and the two DS-absence NSECs
    assert_equal 5, @verified
  end

  def test_the_budget_still_bounds_the_distinct_verifications
    result = validate(chain_response, LIMITS.with(dnssec_max_sig_verify: 4))
    assert_equal :bogus, result.dnssec_state
    assert_equal :sig_verify_exceeded, result.reason
    assert_operator @verified, :<=, 4
  end

  # The cache hands the same records back with their TTLs counting down; a
  # verification does not depend on them, so they must not defeat the reuse.
  def test_reuse_ignores_the_ttls_of_the_records
    calls = Hash.new(0)
    resolve = @resolve
    @resolve = lambda do |name, type|
      msg = resolve.call(name, type)
      calls[[name, type]] += 1
      decrement_ttls(msg, calls[[name, type]])
    end
    assert_equal :insecure, validate(chain_response, LIMITS).dnssec_state
    assert_equal 5, @verified
  end

  private

  def chain_response
    cnames = HOPS.each_cons(2).map do |owner, target|
      unsigned(owner, T[:CNAME], [W::RR::CNAME.new(name: owner, ttl: 300, target: target)])
    end
    final = unsigned(HOPS.last, T[:A], [W::RR::A.new(name: HOPS.last, ttl: 300, addr: IPAddr.new("192.0.2.1"))])
    response(qname: HOPS.first, answers: cnames + [final])
  end

  def unsigned(owner, type, rrs)
    DNS::Chain::RRSet.new(owner: owner, type: type, rrs: rrs.freeze, rrsigs: [].freeze)
  end

  def decrement_ttls(msg, by)
    lower = ->(rr) { rr.respond_to?(:ttl) ? rr.with(ttl: rr.ttl - by) : rr }
    msg.with(answers: msg.answers.map(&lower).freeze, authority: msg.authority.map(&lower).freeze)
  end

  def validate(resp, limits)
    DV.validate(response: resp, client_query: client_query(HOPS.first), trust_anchors: @anchors, now: NOW,
      limits: limits, resolve_message: @resolve, verify: @verify)
  end

  def response(qname:, answers: [], authority: [])
    ans = answers.flat_map { |rs| rs.rrs + rs.rrsigs }
    auth = authority.flat_map { |rs| rs.rrs + rs.rrsigs }
    W::Message.new(
      header: W::Header.new(id: 1, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 1, ra: 1, z: 0, ad: 0, cd: 0,
        rcode: W::RCODE[:noerror], qd_count: 1, an_count: ans.length, ns_count: auth.length, ar_count: 0),
      questions: [W::Question.new(qname: qname, qtype: T[:A], qclass: 1)].freeze,
      answers: ans.freeze, authority: auth.freeze, additional: [].freeze, edns: nil
    )
  end

  def client_query(qname)
    edns = W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze)
    W::Message.new(
      header: W::Header.new(id: 1, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0, z: 0, ad: 0, cd: 0,
        rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: 1),
      questions: [W::Question.new(qname: qname, qtype: T[:A], qclass: 1)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end
end
