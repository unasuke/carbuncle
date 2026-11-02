# frozen_string_literal: true

require "test_helper"
require "dnssec_signer"

# Phase 6 spec B-0 / B-1 — forged and malformed DNSSEC responses an on-path
# attacker (or a broken authority) can produce, driven through the
# engine-agnostic 2nd pass (Shared::DnssecValidation). All three engines call
# this same path (see test/engines/conformance/test_dnssec.rb), so the
# outcome here is the outcome on every engine.
class TestDnssecAttacks < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  DNS = Carbuncle::Resolver::Pure::DNSSEC
  DV = Carbuncle::Resolver::Shared::DnssecValidation
  T = W::TYPE
  NOW = DnssecSigner::NOW

  def setup
    @root = DnssecSigner::Zone.new(".")
    @example = DnssecSigner::Zone.new("example.")
    @evil = DnssecSigner::Zone.new("evil.")
    @anchors = DNS::TrustAnchor::Anchors.new(
      by_zone: {"." => {dnskeys: [@root.ksk_dnskey].freeze, ds: [].freeze}}.freeze
    )
    @fetches = {
      [".", T[:DNSKEY]] => msg(".", [@root.dnskey_rrset]),
      ["example.", T[:DS]] => msg("example.", [@root.sign_rrset("example.", T[:DS], [@example.ds])]),
      ["example.", T[:DNSKEY]] => msg("example.", [@example.dnskey_rrset]),
      ["evil.", T[:DS]] => msg("evil.", [@root.sign_rrset("evil.", T[:DS], [@evil.ds])]),
      ["evil.", T[:DNSKEY]] => msg("evil.", [@evil.dnskey_rrset])
    }
    @resolve = ->(name, type) { @fetches.fetch([name, type]) { flunk "unexpected fetch #{name} #{type}" } }
    @verify = ->(canonical, rrsig, keys) { DNS.validate_rrset(canonical, rrsig, keys, NOW) }
  end

  # --- R-02: an RRSIG whose signer is not the owner's zone ------------------

  def test_answer_signed_by_another_zone_is_not_secure
    forged = @evil.sign_rrset("www.example.", T[:A], [a_rr("www.example.", "198.51.100.66")])
    result = validate(response(answers: [forged]))
    refute_equal :secure, result.dnssec_state
    assert result.servfail?, "a forged signature must not pass as an unsigned answer either"
  end

  def test_foreign_rrsig_next_to_a_valid_one_is_ignored
    rrs = [a_rr("www.example.", "192.0.2.7")]
    good = @example.sign_rrset("www.example.", T[:A], rrs)
    foreign = @evil.sign_rrset("www.example.", T[:A], rrs)
    both = good.with(rrsigs: (foreign.rrsigs + good.rrsigs).freeze)
    assert_equal :secure, validate(response(answers: [both])).dnssec_state
  end

  # --- R-12: try every matching RRSIG, not only the first ------------------

  def test_expired_rrsig_in_front_of_a_valid_one_still_validates
    rrs = [a_rr("www.example.", "192.0.2.7")]
    good = @example.sign_rrset("www.example.", T[:A], rrs)
    expired = @example.sign_rrset("www.example.", T[:A], rrs, now: NOW - 10 * 86_400)
    both = good.with(rrsigs: (expired.rrsigs + good.rrsigs).freeze)
    assert_equal :secure, validate(response(answers: [both])).dnssec_state
  end

  def test_only_expired_rrsigs_are_bogus
    expired = @example.sign_rrset("www.example.", T[:A], [a_rr("www.example.", "192.0.2.7")], now: NOW - 10 * 86_400)
    assert_equal :bogus, validate(response(answers: [expired])).dnssec_state
  end

  # --- R-05: a wildcard-expanded answer needs a no-closer-match proof ------

  def test_wildcard_answer_without_denial_proof_is_bogus
    # *.example. signature replayed for www.example. (labels = 1 < 2).
    wild = @example.sign_rrset("www.example.", T[:A], [a_rr("www.example.", "192.0.2.99")], labels: 1)
    assert_equal :bogus, validate(response(answers: [wild])).dnssec_state
  end

  def test_wildcard_answer_with_nsec_proof_is_secure
    wild = @example.sign_rrset("www.example.", T[:A], [a_rr("www.example.", "192.0.2.99")], labels: 1)
    # NSEC from the apex to a name after www.example. proves www.example. does
    # not exist, so the wildcard legitimately answered.
    nsec = D::NSEC.new(name: "example.", ttl: 300, next_domain: "zzz.example.",
      types: [T[:SOA], T[:NS], T[:DNSKEY], T[:RRSIG], T[:NSEC]].freeze)
    proof = @example.sign_rrset("example.", T[:NSEC], [nsec])
    assert_equal :secure, validate(response(answers: [wild], authority: [proof])).dnssec_state
  end

  def test_wildcard_answer_for_an_existing_name_is_bogus
    wild = @example.sign_rrset("www.example.", T[:A], [a_rr("www.example.", "192.0.2.99")], labels: 1)
    # The NSEC owned by www.example. says the name exists: no wildcard here.
    nsec = D::NSEC.new(name: "www.example.", ttl: 300, next_domain: "zzz.example.",
      types: [T[:A], T[:RRSIG], T[:NSEC]].freeze)
    proof = @example.sign_rrset("www.example.", T[:NSEC], [nsec])
    assert_equal :bogus, validate(response(answers: [wild], authority: [proof])).dnssec_state
  end

  # --- R-06: an opt-out NSEC3 cannot prove NXDOMAIN ------------------------

  def test_optout_nxdomain_is_insecure_not_secure
    chain = @example.nsec3_chain(["example.", "a.example.", "w.example."],
      {"example." => [T[:SOA], T[:NS], T[:DNSKEY], T[:RRSIG], 51]}, flags: 1)
    result = validate(response(rcode: W::RCODE[:nxdomain], qname: "unsigned.example.", authority: chain),
      qname: "unsigned.example.")
    assert_equal :insecure, result.dnssec_state
    refute result.servfail?
    assert_equal 0, result.ad
  end

  # --- R-07: a delegation-point NSEC cannot deny names below the cut -------

  def test_parent_nsec_at_a_delegation_does_not_deny_the_child
    # example. delegates child.example.; its NSEC at the cut (NS, no SOA)
    # spans names under the child zone in canonical order.
    nsec = D::NSEC.new(name: "child.example.", ttl: 300, next_domain: "d.example.",
      types: [T[:NS], T[:DS], T[:RRSIG], T[:NSEC]].freeze)
    proof = @example.sign_rrset("child.example.", T[:NSEC], [nsec])
    wild = D::NSEC.new(name: "example.", ttl: 300, next_domain: "child.example.",
      types: [T[:SOA], T[:NS], T[:DNSKEY], T[:RRSIG], T[:NSEC]].freeze)
    wild_proof = @example.sign_rrset("example.", T[:NSEC], [wild])
    result = validate(response(rcode: W::RCODE[:nxdomain], qname: "www.child.example.", authority: [proof, wild_proof]),
      qname: "www.child.example.")
    refute_equal :secure, result.dnssec_state
  end

  # --- R-08: an NSEC matching the wildcard proves it exists ----------------

  def test_nsec_matching_the_wildcard_does_not_prove_nxdomain
    cover = D::NSEC.new(name: "a.example.", ttl: 300, next_domain: "c.example.",
      types: [T[:A], T[:RRSIG], T[:NSEC]].freeze)
    wild = D::NSEC.new(name: "*.example.", ttl: 300, next_domain: "a.example.",
      types: [T[:A], T[:RRSIG], T[:NSEC]].freeze)
    proofs = [@example.sign_rrset("a.example.", T[:NSEC], [cover]), @example.sign_rrset("*.example.", T[:NSEC], [wild])]
    result = validate(response(rcode: W::RCODE[:nxdomain], qname: "b.example.", authority: proofs), qname: "b.example.")
    refute_equal :secure, result.dnssec_state
  end

  private

  def a_rr(name, addr)
    W::RR::A.new(name: name, ttl: 300, addr: IPAddr.new(addr))
  end

  def validate(resp, qname: "www.example.")
    DV.validate(response: resp, client_query: client_query(qname), trust_anchors: @anchors, now: NOW,
      limits: Carbuncle::Resolver::Shared::LIMITS_V0, resolve_message: @resolve, verify: @verify)
  end

  def msg(qname, rrsets)
    response(answers: rrsets, qname: qname)
  end

  def response(answers: [], authority: [], rcode: W::RCODE[:noerror], qname: "www.example.")
    ans = answers.flat_map { |rs| rs.rrs + rs.rrsigs }
    auth = authority.flat_map { |rs| rs.rrs + rs.rrsigs }
    W::Message.new(
      header: W::Header.new(id: 1, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 1, ra: 1, z: 0, ad: 0, cd: 0,
        rcode: rcode, qd_count: 1, an_count: ans.length, ns_count: auth.length, ar_count: 0),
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
