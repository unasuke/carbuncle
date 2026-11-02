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

  # Phase 6 spec B-2 (R-03): a DS NODATA whose NSEC lacks the NS bit is not a
  # zone cut. The chain must step over the name instead of calling the rest of
  # the tree unsigned.
  def test_empty_non_terminal_between_cuts_is_stepped_over
    # example. delegates a.b.example. directly; b.example. is an empty
    # non-terminal with no NSEC of its own.
    child = DnssecSigner::Zone.new("a.b.example.")
    ent_proof = D::NSEC.new(name: "example.", ttl: 3600, next_domain: "a.b.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS], W::TYPE[:RRSIG], W::TYPE[:NSEC], W::TYPE[:DNSKEY]].freeze)
    fetches = base_fetches.merge(
      ["b.example.", :DS] => Chain::Fetch.new(rrset: nil, denial: [@example.sign_rrset("example.", W::TYPE[:NSEC], [ent_proof])]),
      ["a.b.example.", :DS] => Chain::Fetch.new(rrset: @example.sign_rrset("a.b.example.", W::TYPE[:DS], [child.ds]), denial: nil),
      ["a.b.example.", :DNSKEY] => Chain::Fetch.new(rrset: child.dnskey_rrset, denial: nil)
    )
    rrs = [W::RR::A.new(name: "www.a.b.example.", ttl: 300, addr: IPAddr.new("192.0.2.9"))]
    answer = child.sign_rrset("www.a.b.example.", W::TYPE[:A], rrs)
    state = Chain.start(query: {qname: "www.a.b.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: answer, trust_anchors: @anchors, now: NOW)
    dnssec_state, = drive(state, fetches)
    assert_equal :secure, dnssec_state
  end

  # What authorities really send for an empty non-terminal: one NSEC whose
  # next name lies below it, and no wildcard proof (RFC 4035 §3.1.3.2).
  def test_empty_non_terminal_with_only_a_covering_nsec_is_stepped_over
    child = DnssecSigner::Zone.new("a.b.example.")
    ent_proof = D::NSEC.new(name: "a.example.", ttl: 3600, next_domain: "a.b.example.",
      types: [W::TYPE[:A], W::TYPE[:RRSIG], W::TYPE[:NSEC]].freeze)
    fetches = base_fetches.merge(
      ["b.example.", :DS] => Chain::Fetch.new(rrset: nil, denial: [@example.sign_rrset("a.example.", W::TYPE[:NSEC], [ent_proof])]),
      ["a.b.example.", :DS] => Chain::Fetch.new(rrset: @example.sign_rrset("a.b.example.", W::TYPE[:DS], [child.ds]), denial: nil),
      ["a.b.example.", :DNSKEY] => Chain::Fetch.new(rrset: child.dnskey_rrset, denial: nil)
    )
    rrs = [W::RR::A.new(name: "www.a.b.example.", ttl: 300, addr: IPAddr.new("192.0.2.9"))]
    answer = child.sign_rrset("www.a.b.example.", W::TYPE[:A], rrs)
    state = Chain.start(query: {qname: "www.a.b.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: answer, trust_anchors: @anchors, now: NOW)
    dnssec_state, = drive(state, fetches)
    assert_equal :secure, dnssec_state
  end

  def test_signer_that_is_not_a_zone_is_bogus_not_insecure
    # An RRSIG naming www.example. (a host, not a zone) as signer. The parent's
    # DS NODATA for www.example. has no NS bit, so it is no unsigned
    # delegation — and a "zone" with no cut cannot have signed anything.
    fake = DnssecSigner::Zone.new("www.example.")
    rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new("198.51.100.66"))]
    answer = fake.sign_rrset("www.example.", W::TYPE[:A], rrs)
    host_nsec = D::NSEC.new(name: "www.example.", ttl: 3600, next_domain: "zzz.example.",
      types: [W::TYPE[:A], W::TYPE[:RRSIG], W::TYPE[:NSEC]].freeze)
    fetches = base_fetches.merge(
      ["www.example.", :DS] => Chain::Fetch.new(rrset: nil, denial: [@example.sign_rrset("www.example.", W::TYPE[:NSEC], [host_nsec])])
    )
    state = Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: answer, trust_anchors: @anchors, now: NOW)
    dnssec_state, = drive(state, fetches)
    assert_equal :bogus, dnssec_state
  end

  # Phase 6 spec B-7 (R-14): only unsupported DS (here RSASHA1, algorithm 5)
  # means the zone is unsigned as far as we can tell — insecure, not bogus.
  def test_ds_with_only_an_unsupported_algorithm_is_insecure
    sha1_ds = D::DS.new(name: "example.", ttl: 3600, key_tag: 12345, algorithm: 5, digest_type: 2, digest: "\x00".b * 32)
    fetches = base_fetches.merge(["example.", :DS] => Chain::Fetch.new(rrset: @root.sign_rrset("example.", W::TYPE[:DS], [sha1_ds]), denial: nil))
    state = Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: www_a_rrset, trust_anchors: @anchors, now: NOW)
    assert_equal [:insecure, :unsupported_algorithm], drive(state, fetches)
  end

  def test_supported_ds_next_to_an_unsupported_one_still_validates
    sha1_ds = D::DS.new(name: "example.", ttl: 3600, key_tag: 12345, algorithm: 5, digest_type: 2, digest: "\x00".b * 32)
    both = @root.sign_rrset("example.", W::TYPE[:DS], [sha1_ds, @example.ds])
    fetches = base_fetches.merge(["example.", :DS] => Chain::Fetch.new(rrset: both, denial: nil))
    state = Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: www_a_rrset, trust_anchors: @anchors, now: NOW)
    assert_equal :secure, drive(state, fetches).first
  end

  # Phase 6 spec B-8 (R-09): a DS pointing only at an RSA key longer than
  # dnssec_max_rsa_bits is treated like an unsupported algorithm.
  def test_ds_backed_only_by_an_oversized_rsa_key_is_insecure
    rsa = OpenSSL::PKey::RSA.generate(2048)
    n = rsa.n.to_s(2)
    e = rsa.e.to_s(2)
    key = D::DNSKEY.new(name: "example.", ttl: 3600, flags: 257, protocol: 3, algorithm: 8,
      public_key: [e.bytesize].pack("C") + e + n)
    ds = D::DS.new(name: "example.", ttl: 3600, key_tag: D.key_tag(key), algorithm: 8, digest_type: 2,
      digest: DNSSEC.ds_digest(key, 2))
    rrset = Chain::RRSet.new(owner: "example.", type: W::TYPE[:DNSKEY], rrs: [key].freeze, rrsigs: [].freeze)
    fetches = base_fetches.merge(
      ["example.", :DS] => Chain::Fetch.new(rrset: @root.sign_rrset("example.", W::TYPE[:DS], [ds]), denial: nil),
      ["example.", :DNSKEY] => Chain::Fetch.new(rrset: rrset, denial: nil)
    )
    limits = Carbuncle::Resolver::Shared::LIMITS_V0.with(dnssec_max_rsa_bits: 1024)
    state = Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: www_a_rrset, trust_anchors: @anchors, now: NOW, limits: limits)
    assert_equal [:insecure, :unsupported_key_size], drive(state, fetches)
    assert_equal 2048, DNSSEC.rsa_modulus_bits(key.public_key)
  end

  # Automated security review of the B-8 commit: the DNSKEY RRset is not yet
  # authenticated when the key-size decision is made. Stripping the usable key
  # must not turn a zone with an oversized second key into "insecure".
  def test_stripping_the_usable_key_is_not_a_downgrade
    rsa = OpenSSL::PKey::RSA.generate(2048)
    e = rsa.e.to_s(2)
    big = D::DNSKEY.new(name: "example.", ttl: 3600, flags: 257, protocol: 3, algorithm: 8,
      public_key: [e.bytesize].pack("C") + e + rsa.n.to_s(2))
    big_ds = D::DS.new(name: "example.", ttl: 3600, key_tag: D.key_tag(big), algorithm: 8, digest_type: 2,
      digest: DNSSEC.ds_digest(big, 2))
    both_ds = @root.sign_rrset("example.", W::TYPE[:DS], [@example.ds, big_ds])
    stripped = Chain::RRSet.new(owner: "example.", type: W::TYPE[:DNSKEY], rrs: [big].freeze, rrsigs: [].freeze)
    fetches = base_fetches.merge(
      ["example.", :DS] => Chain::Fetch.new(rrset: both_ds, denial: nil),
      ["example.", :DNSKEY] => Chain::Fetch.new(rrset: stripped, denial: nil)
    )
    limits = Carbuncle::Resolver::Shared::LIMITS_V0.with(dnssec_max_rsa_bits: 1024)
    state = Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: www_a_rrset, trust_anchors: @anchors, now: NOW, limits: limits)
    assert_equal :bogus, drive(state, fetches).first
  end

  def test_rsa_key_with_an_oversized_exponent_is_unusable
    limits = Carbuncle::Resolver::Shared::LIMITS_V0
    n = "\xC1".b + ("\x01".b * 255) # a 2048-bit modulus
    small = D::DNSKEY.new(name: "example.", ttl: 1, flags: 256, protocol: 3, algorithm: 8, public_key: "\x03\x01\x00\x01".b + n)
    huge_e = "\x01".b * 200
    huge = D::DNSKEY.new(name: "example.", ttl: 1, flags: 256, protocol: 3, algorithm: 8,
      public_key: [0, huge_e.bytesize].pack("Cn") + huge_e + n)
    assert DNSSEC.usable_key?(small, limits)
    refute DNSSEC.usable_key?(huge, limits)
  end

  def flip(bytes)
    out = bytes.dup
    out.setbyte(out.bytesize - 1, out.getbyte(out.bytesize - 1) ^ 0x01)
    out
  end
end
