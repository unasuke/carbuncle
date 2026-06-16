# frozen_string_literal: true

require "test_helper"
require "dnssec_signer"

# Integration test for the chain-of-trust state machine. Builds a signed
# root -> example. hierarchy with real ECDSA keys and drives Chain end-to-end
# with a stub driver that serves prebuilt RRsets and runs real validate_rrset.
class TestDnssecChain < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  DNSSEC = Carbuncle::Resolver::Pure::DNSSEC
  Chain = Carbuncle::Resolver::Pure::DNSSEC::Chain
  NOW = DnssecSigner::NOW

  def setup
    @root = DnssecSigner::Zone.new(".")
    @example = DnssecSigner::Zone.new("example.")
    # DS(example) published in root, signed by root ZSK.
    @ds_example = @root.sign_rrset("example.", W::TYPE[:DS], [@example.ds])
    # Trust anchor: root KSK in DNSKEY form.
    @anchors = anchors_with(dnskeys: {"." => [@root.ksk_dnskey]})
  end

  def anchors_with(dnskeys: {}, ds: {})
    by_zone = {}
    (dnskeys.keys | ds.keys).each do |z|
      by_zone[z] = {dnskeys: (dnskeys[z] || []).freeze, ds: (ds[z] || []).freeze}
    end
    Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor::Anchors.new(by_zone: by_zone.freeze)
  end

  # Drive the chain to completion. `fetches` maps [name, type] => Chain::Fetch.
  def drive(state, fetches)
    250.times do
      action = Chain.next_action(state)
      case action[0]
      when :fetch_rrset
        _, name, type = action
        f = fetches.fetch([name, type]) { flunk "unexpected fetch #{name} #{type}" }
        state = Chain.apply_fetch(state, f)
      when :verify
        _, _label, canonical, rrsig, keys = action
        result = DNSSEC.validate_rrset(canonical, rrsig, keys, state.now, limits: state.limits)
        state = Chain.apply_verify(state, result)
      when :done
        return [action[1], action[2]]
      end
    end
    flunk "chain did not terminate"
  end

  def base_fetches
    {
      [".", :DNSKEY] => Chain::Fetch.new(rrset: @root.dnskey_rrset, denial: nil),
      ["example.", :DS] => Chain::Fetch.new(rrset: @ds_example, denial: nil),
      ["example.", :DNSKEY] => Chain::Fetch.new(rrset: @example.dnskey_rrset, denial: nil)
    }
  end

  def www_a_rrset
    rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new("192.0.2.7"))]
    @example.sign_rrset("www.example.", W::TYPE[:A], rrs)
  end

  def test_secure_positive
    answer = www_a_rrset
    state = Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: answer, trust_anchors: @anchors, now: NOW)
    dnssec_state, = drive(state, base_fetches)
    assert_equal :secure, dnssec_state
  end

  def test_bogus_tampered_answer
    answer = www_a_rrset
    bad_sig = answer.rrsigs.first
    tampered = bad_sig.with(signature: flip(bad_sig.signature))
    answer = answer.with(rrsigs: [tampered].freeze)
    state = Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: answer, trust_anchors: @anchors, now: NOW)
    dnssec_state, = drive(state, base_fetches)
    assert_equal :bogus, dnssec_state
  end

  def test_insecure_unsigned_delegation
    # DS(example) does not exist: root authenticates NODATA-DS via an NSEC that
    # has the NS bit (delegation) but not the DS bit. Subtree is unsigned.
    nsec = D::NSEC.new(name: "example.", ttl: 3600, next_domain: "zzz.",
      types: [W::TYPE[:NS], W::TYPE[:RRSIG], W::TYPE[:NSEC]].freeze)
    denial = @root.sign_rrset("example.", W::TYPE[:NSEC], [nsec])
    fetches = base_fetches.merge(["example.", :DS] => Chain::Fetch.new(rrset: nil, denial: [denial]))
    answer = www_a_rrset
    state = Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: answer, trust_anchors: @anchors, now: NOW)
    dnssec_state, = drive(state, fetches)
    assert_equal :insecure, dnssec_state
  end

  def test_bogus_when_ds_does_not_match_dnskey
    # Parent publishes a DS for a *different* key -> chain broken -> bogus.
    other = DnssecSigner::Zone.new("example.")
    bad_ds = @root.sign_rrset("example.", W::TYPE[:DS], [other.ds])
    fetches = base_fetches.merge(["example.", :DS] => Chain::Fetch.new(rrset: bad_ds, denial: nil))
    answer = www_a_rrset
    state = Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: answer, trust_anchors: @anchors, now: NOW)
    dnssec_state, = drive(state, fetches)
    assert_equal :bogus, dnssec_state
  end

  def test_secure_nxdomain
    # NXDOMAIN for nope.example.: NSEC covering it + wildcard proof, signed by
    # the (securely established) example zone.
    apex_nsec = D::NSEC.new(name: "example.", ttl: 3600, next_domain: "a.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS], W::TYPE[:RRSIG], W::TYPE[:NSEC], W::TYPE[:DNSKEY]].freeze)
    cover_nsec = D::NSEC.new(name: "a.example.", ttl: 3600, next_domain: "z.example.",
      types: [W::TYPE[:A], W::TYPE[:RRSIG], W::TYPE[:NSEC]].freeze)
    d1 = @example.sign_rrset("example.", W::TYPE[:NSEC], [apex_nsec])
    d2 = @example.sign_rrset("a.example.", W::TYPE[:NSEC], [cover_nsec])
    state = Chain.start(query: {qname: "nope.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :negative, denial: [d1, d2], trust_anchors: @anchors, now: NOW)
    dnssec_state, reason = drive(state, base_fetches)
    assert_equal :secure, dnssec_state, "reason=#{reason}"
  end

  def flip(bytes)
    out = bytes.dup
    out.setbyte(out.bytesize - 1, out.getbyte(out.bytesize - 1) ^ 0x01)
    out
  end
end
