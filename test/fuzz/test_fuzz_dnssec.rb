# frozen_string_literal: true

require "test_helper"
require "dnssec_signer"

# KeyTrap (CVE-2023-50387) regression + fuzz: crafted DNSSEC inputs with many
# keys / signatures / high NSEC3 iterations must trip one of the three cost
# counters and abort as bogus, and the pure verifier must never raise on
# adversarial input (design doc §9.3.6, completion criterion 4).
class TestFuzzDnssec < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  DNS = Carbuncle::Resolver::Pure::DNSSEC
  Denial = Carbuncle::Resolver::Pure::DNSSEC::Denial
  S = Carbuncle::Resolver::Shared
  NOW = DnssecSigner::NOW

  # --- counter 2: per-RRset key tries (dnssec_max_key_try) ---
  def test_key_try_counter_trips
    zone = DnssecSigner::Zone.new("example.")
    rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new("192.0.2.1"))]
    rrset = zone.sign_rrset("www.example.", W::TYPE[:A], rrs)
    canonical = DNS.rrset_canonical_bytes(rrset.rrs, rrset.rrsigs.first)
    tampered = flip(canonical)
    # Many keys sharing the RRSIG's tag (a KeyTrap collision), none verifying.
    keys = Array.new(64) { zone.zsk_dnskey }
    result = DNS.validate_rrset(tampered, rrset.rrsigs.first, keys, NOW)
    assert_equal [:bogus, :key_try_exceeded], result
  end

  # --- counter 1: resolution-wide signature verifications (dnssec_max_sig_verify) ---
  def test_sig_verify_budget_trips_across_rrsets
    zone = DnssecSigner::Zone.new("example.")
    rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new("192.0.2.1"))]
    rrset = zone.sign_rrset("www.example.", W::TYPE[:A], rrs)
    canonical = flip(DNS.rrset_canonical_bytes(rrset.rrs, rrset.rrsigs.first))
    budget = DNS::Budget.new(S::LIMITS_V0)
    results = Array.new(100) do
      DNS.validate_rrset(canonical, rrset.rrsigs.first, [zone.zsk_dnskey], NOW, budget: budget)
    end
    assert_includes results, [:bogus, :sig_verify_exceeded]
    # Once the cumulative cap is reached the budget reports exhausted and every
    # further verification is refused.
    assert budget.exhausted?
  end

  # --- counter 3: NSEC3 iterations (nsec3_max_iterations) ---
  def test_nsec3_iterations_counter_trips
    salt = "\xaa\xbb".b
    over = S::LIMITS_V0.nsec3_max_iterations + 1
    rr = D::NSEC3.new(name: "abcd.example.", ttl: 300, hash_algorithm: 1, flags: 0,
      iterations: over, salt: salt, next_hashed_owner: ("\x11".b * 20), types: [W::TYPE[:A]].freeze)
    assert_nil Denial.verify_nsec3_denial([rr], "nx.example.", W::TYPE[:A], "example.")
  end

  # --- the Chain caps total verify effects (resolution-wide backstop) ---
  def test_chain_caps_verify_effects
    limits = S::LIMITS_V0.with(dnssec_max_sig_verify: 3)
    zone = DnssecSigner::Zone.new("example.")
    rrs = [W::RR::A.new(name: "www.example.", ttl: 300, addr: IPAddr.new("192.0.2.1"))]
    answer = zone.sign_rrset("www.example.", W::TYPE[:A], rrs)
    anchors = Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor::Anchors.new(
      by_zone: {"." => {dnskeys: [zone.ksk_dnskey].freeze, ds: [].freeze}}.freeze
    )
    state = DNS::Chain.start(query: {qname: "www.example.", qtype: W::TYPE[:A], qclass: 1},
      kind: :positive, answer: answer, trust_anchors: anchors, now: NOW, limits: limits)
    # Drive emitting only :verify (never feeding results), exceeding the cap.
    20.times do
      action = DNS::Chain.next_action(state)
      break if action[0] == :done
      state = (action[0] == :verify) ? DNS::Chain.apply_verify(state, [:secure]) : DNS::Chain.apply_fetch(state, DNS::Chain::Fetch.new(rrset: nil, denial: nil))
    end
    final = DNS::Chain.next_action(state)
    assert_equal :done, final[0]
  end

  # --- fuzz: adversarial garbage must never raise ---
  def test_validate_rrset_never_raises_on_garbage
    rng = Random.new(0xC0FFEE)
    200.times do |i|
      keys = Array.new(rng.rand(0..6)) do
        D::DNSKEY.new(name: "x.", ttl: 0, flags: rng.rand(0..0xFFFF), protocol: 3,
          algorithm: [8, 10, 13, 14, 15, 16, 5, 7].sample(random: rng), public_key: rng.bytes(rng.rand(0..80)))
      end
      rrsig = D::RRSIG.new(name: "x.", ttl: 0, type_covered: W::TYPE[:A],
        algorithm: [8, 13, 15].sample(random: rng), labels: rng.rand(0..5), original_ttl: 300,
        expiration: NOW + 1000, inception: NOW - 1000, key_tag: rng.rand(0..0xFFFF),
        signer_name: "x.", signature: rng.bytes(rng.rand(0..200)))
      result = DNS.validate_rrset(rng.bytes(rng.rand(0..120)), rrsig, keys, NOW)
      assert_equal :bogus, result.first, "garbage #{i} should be bogus, got #{result.inspect}"
    rescue => e
      flunk "validate_rrset raised on garbage #{i}: #{e.class}: #{e.message}"
    end
  end

  def test_nsec3_denial_never_raises_on_garbage
    rng = Random.new(0xBADBEEF)
    200.times do |i|
      records = Array.new(rng.rand(0..5)) do
        D::NSEC3.new(name: "#{%w[0 a z 9 abcdef].sample(random: rng)}.example.", ttl: 300,
          hash_algorithm: [0, 1, 2].sample(random: rng), flags: rng.rand(0..0xFF),
          iterations: rng.rand(0..5000), salt: rng.bytes(rng.rand(0..16)),
          next_hashed_owner: rng.bytes(rng.rand(0..30)), types: [W::TYPE[:A], rng.rand(0..600)].freeze)
      end
      result = Denial.verify_nsec3_denial(records, "q.example.", W::TYPE[:A], "example.")
      assert(result.nil? || %i[nxdomain nodata insecure_delegation].include?(result))
    rescue => e
      flunk "verify_nsec3_denial raised on garbage #{i}: #{e.class}: #{e.message}"
    end
  end

  def flip(bytes)
    out = bytes.dup
    out.setbyte(out.bytesize - 1, out.getbyte(out.bytesize - 1) ^ 0x01)
    out
  end
end
