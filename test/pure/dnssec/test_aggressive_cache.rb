# frozen_string_literal: true

require "test_helper"

class TestDnssecAggressiveCache < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  AC = Carbuncle::Resolver::Pure::DNSSEC::AggressiveCache
  T = W::TYPE
  NOW = 1000.0

  def nsec(owner, nxt, types)
    D::NSEC.new(name: owner, ttl: 3600, next_domain: nxt, types: types.freeze)
  end

  def cache_with_example_nxdomain
    cache = AC.new(capacity: 100)
    # example. zone: apex NSEC and a covering NSEC enabling NXDOMAIN + wildcard.
    apex = nsec("example.", "a.example.", [T[:SOA], T[:NS], T[:RRSIG], T[:NSEC], T[:DNSKEY]])
    cover = nsec("a.example.", "z.example.", [T[:A], T[:RRSIG], T[:NSEC]])
    cache.insert(zone: "example.", nsec: [apex, cover], expires_at: NOW + 3600)
    cache
  end

  def test_synthesize_nxdomain_from_cached_nsec
    cache = cache_with_example_nxdomain
    # b.example. is covered by a.->z. and wildcard *.example by apex -> NXDOMAIN
    assert_equal :nxdomain, cache.synthesize("b.example.", T[:A], W::CLASS_IN, NOW)
  end

  def test_synthesize_nodata_from_matching_nsec
    cache = AC.new(capacity: 100)
    rr = nsec("a.example.", "z.example.", [T[:A], T[:RRSIG], T[:NSEC]])
    cache.insert(zone: "example.", nsec: [rr], expires_at: NOW + 3600)
    # a.example. exists with A but not TXT -> NODATA
    assert_equal :nodata, cache.synthesize("a.example.", T[:TXT], W::CLASS_IN, NOW)
  end

  # Phase 6 spec R-07 / RFC 8198 Appendix B: the parent's NSEC at a zone cut
  # (NS, no SOA) spans names inside the child zone in canonical order; it
  # must not let the cache answer for them.
  def test_delegation_nsec_does_not_deny_names_below_the_cut
    cache = AC.new(capacity: 100)
    apex = nsec("example.", "child.example.", [T[:SOA], T[:NS], T[:RRSIG], T[:NSEC], T[:DNSKEY]])
    cut = nsec("child.example.", "d.example.", [T[:NS], T[:DS], T[:RRSIG], T[:NSEC]])
    cache.insert(zone: "example.", nsec: [apex, cut], expires_at: NOW + 3600)
    assert_nil cache.synthesize("www.child.example.", T[:A], W::CLASS_IN, NOW)
    assert_nil cache.synthesize("child.example.", T[:A], W::CLASS_IN, NOW),
      "a cut's NSEC says nothing about types other than DS"
  end

  def test_miss_returns_nil_for_uncovered_name
    cache = cache_with_example_nxdomain
    # name outside the cached range -> cannot synthesize -> upstream
    assert_nil cache.synthesize("zzz.example.", T[:A], W::CLASS_IN, NOW)
  end

  def test_expired_records_not_used
    cache = cache_with_example_nxdomain
    assert_nil cache.synthesize("b.example.", T[:A], W::CLASS_IN, NOW + 4000)
  end

  def test_evict_expired
    cache = cache_with_example_nxdomain
    assert_equal 2, cache.size
    assert_equal 2, cache.evict_expired(NOW + 4000)
    assert_equal 0, cache.size
  end

  def test_non_in_class_not_synthesized
    cache = cache_with_example_nxdomain
    assert_nil cache.synthesize("b.example.", T[:A], 3, NOW) # CH class
  end

  def test_capacity_eviction
    cache = AC.new(capacity: 2)
    3.times do |i|
      cache.insert(zone: "z#{i}.", nsec: [nsec("z#{i}.", "zz#{i}.", [T[:A]])], expires_at: NOW + 3600)
    end
    assert_equal 2, cache.size
  end

  DENIAL = Carbuncle::Resolver::Pure::DNSSEC::Denial
  ALPHABET = "0123456789abcdefghijklmnopqrstuv"

  def base32hex_encode(bytes)
    bits = 0
    value = 0
    out = +""
    bytes.each_byte do |b|
      value = (value << 8) | b
      bits += 8
      while bits >= 5
        bits -= 5
        out << ALPHABET[(value >> bits) & 0x1F]
      end
    end
    out << ALPHABET[(value << (5 - bits)) & 0x1F] if bits > 0
    out
  end

  def test_nsec3_opt_out_refused_for_aggressive_nxdomain
    # An opt-out NSEC3 covering the next closer must NOT yield an aggressive
    # NXDOMAIN (RFC 8198 §5.2). Build a minimal opt-out chain over example.
    salt = ["aabbccdd"].pack("H*")
    probe = D::NSEC3.new(name: "x.", ttl: 0, hash_algorithm: 1, flags: 0, iterations: 5, salt: salt, next_hashed_owner: "", types: [])
    names = ["example.", "a.example.", "w.example."]
    entries = names.map { |n| [DENIAL.nsec3_hash(n, probe), n] }.sort_by(&:first)
    records = entries.each_with_index.map do |(hash, name), i|
      nxt = entries[(i + 1) % entries.length].first
      D::NSEC3.new(name: "#{base32hex_encode(hash)}.example.", ttl: 300, hash_algorithm: 1,
        flags: DENIAL::OPT_OUT, iterations: 5, salt: salt, next_hashed_owner: nxt,
        types: ((name == "example.") ? [T[:SOA], T[:NS]] : []).freeze)
    end
    cache = AC.new(capacity: 100)
    cache.insert(zone: "example.", nsec3: records, expires_at: NOW + 3600)
    assert_nil cache.synthesize("nx.example.", T[:A], W::CLASS_IN, NOW)
  end
end
