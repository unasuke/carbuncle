# frozen_string_literal: true

require "test_helper"

class TestDnssecDenial < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  Denial = Carbuncle::Resolver::Pure::DNSSEC::Denial
  T = W::TYPE

  # === canonical name ordering (RFC 4034 §6.1) ===

  def test_name_cmp_ordering
    sorted = ["example.", "a.example.", "z.example.", "*.z.example."]
    assert_equal(-1, Denial.name_cmp("example.", "a.example."))
    assert_equal(1, Denial.name_cmp("z.example.", "a.example."))
    # "*" (0x2a) sorts before letters within the same parent
    assert Denial.name_cmp("*.example.", "a.example.") < 0
    assert_equal sorted, sorted.shuffle.sort { |a, b| Denial.name_cmp(a, b) }
  end

  def test_covered_by_wraparound
    assert Denial.covered_by?("a.example.", "c.example.", "b.example.")
    refute Denial.covered_by?("a.example.", "c.example.", "d.example.")
    # last NSEC of the zone wraps: owner >= next
    assert Denial.covered_by?("z.example.", "example.", "zz.example.")
  end

  # === NSEC (RFC 4035 §5.4) ===

  def nsec(owner, nxt, types)
    D::NSEC.new(name: owner, ttl: 300, next_domain: nxt, types: types.freeze)
  end

  def test_nsec_nodata
    set = [nsec("a.example.", "c.example.", [T[:A], T[:RRSIG], T[:NSEC]])]
    assert_equal :nodata, Denial.verify_nsec_denial(set, "a.example.", T[:TXT], "example.")
    # qtype present → not NODATA
    assert_nil Denial.verify_nsec_denial(set, "a.example.", T[:A], "example.")
  end

  def test_nsec_nxdomain
    set = [
      nsec("example.", "a.example.", [T[:A], T[:NS], T[:SOA], T[:RRSIG], T[:NSEC], T[:DNSKEY]]),
      nsec("a.example.", "c.example.", [T[:A], T[:RRSIG], T[:NSEC]])
    ]
    # b.example does not exist; covered by a→c, wildcard *.example covered by apex
    assert_equal :nxdomain, Denial.verify_nsec_denial(set, "b.example.", T[:A], "example.")
  end

  # Phase 6 spec B-2: an empty non-terminal's NODATA proof is one NSEC
  # covering it whose next name is its descendant.
  def test_nsec_empty_non_terminal_nodata
    cover = D::NSEC.new(name: "a.example.", ttl: 300, next_domain: "x.b.example.", types: [T[:A], T[:NSEC]].freeze)
    assert_equal :nodata, Denial.verify_nsec_denial([cover], "b.example.", T[:A], "example.")
    assert_equal :not_a_cut, Denial.ds_absence([cover], "b.example.", "example.")
  end

  # A zone can only deny names inside it. The last NSEC of sub.example. wraps
  # to the apex and so "covers" example., its parent; that must not prove
  # anything about example. (automated security review of the B-2 commit).
  def test_nsec_cannot_deny_a_name_outside_its_zone
    wrap = D::NSEC.new(name: "z.sub.example.", ttl: 300, next_domain: "sub.example.", types: [T[:A], T[:NSEC]].freeze)
    assert_nil Denial.verify_nsec_denial([wrap], "example.", T[:A], "sub.example.")
    assert_nil Denial.verify_nsec_denial([wrap], "other.", T[:A], "sub.example.")
  end

  def test_nsec3_cannot_deny_a_name_outside_its_zone
    types = {"example." => [T[:SOA], T[:NS], T[:DNSKEY], T[:RRSIG]]}
    chain = build_chain(["example.", "a.example."], types)
    assert_nil Denial.verify_nsec3_denial(chain, "other.", T[:A], "example.")
  end

  def test_ds_absence_reads_the_bitmap
    cut = D::NSEC.new(name: "c.example.", ttl: 300, next_domain: "d.example.", types: [T[:NS], T[:NSEC]].freeze)
    host = D::NSEC.new(name: "h.example.", ttl: 300, next_domain: "i.example.", types: [T[:A], T[:NSEC]].freeze)
    signed = D::NSEC.new(name: "s.example.", ttl: 300, next_domain: "t.example.", types: [T[:NS], T[:DS], T[:NSEC]].freeze)
    assert_equal :unsigned_delegation, Denial.ds_absence([cut], "c.example.", "example.")
    assert_equal :not_a_cut, Denial.ds_absence([host], "h.example.", "example.")
    assert_nil Denial.ds_absence([signed], "s.example.", "example."), "the bitmap says the DS exists"
  end

  def test_nsec_nxdomain_fails_without_wildcard_proof
    set = [nsec("a.example.", "c.example.", [T[:A], T[:RRSIG], T[:NSEC]])]
    # covers b.example but no wildcard NSEC → cannot prove → nil (bogus)
    assert_nil Denial.verify_nsec_denial(set, "b.example.", T[:A], "example.")
  end

  # === NSEC3 hash vector (RFC 5155 Appendix A) ===

  def test_nsec3_hash_rfc5155_vector
    salt = ["aabbccdd"].pack("H*")
    params = D::NSEC3.new(name: "x.example.", ttl: 0, hash_algorithm: 1, flags: 0,
      iterations: 12, salt: salt, next_hashed_owner: "", types: [])
    expected = Denial.base32hex_decode("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom")
    assert_equal expected, Denial.nsec3_hash("example.", params)
    assert_equal Denial.base32hex_decode("35mthgpgcu1qg68fab165klnsnk3dpvl"),
      Denial.nsec3_hash("a.example.", params)
  end

  # === NSEC3 denial (self-built chain; hash independently checked above) ===

  SALT = ["aabbccdd"].pack("H*")
  ITER = 5

  def params_probe
    D::NSEC3.new(name: "x.", ttl: 0, hash_algorithm: 1, flags: 0, iterations: ITER, salt: SALT, next_hashed_owner: "", types: [])
  end

  # Build an NSEC3 chain over existing owner names. types_for maps name=>types.
  def build_chain(names, types_for, flags: 0)
    p = params_probe
    entries = names.map { |n| [Denial.nsec3_hash(n, p), n] }.sort_by(&:first)
    entries.each_with_index.map do |(hash, name), i|
      nxt = entries[(i + 1) % entries.length].first
      owner_label = base32hex_encode(hash)
      D::NSEC3.new(
        name: "#{owner_label}.example.", ttl: 300, hash_algorithm: 1, flags: flags,
        iterations: ITER, salt: SALT, next_hashed_owner: nxt,
        types: (types_for[name] || []).freeze
      )
    end
  end

  def base32hex_encode(bytes)
    alphabet = "0123456789abcdefghijklmnopqrstuv"
    bits = 0
    value = 0
    out = +""
    bytes.each_byte do |b|
      value = (value << 8) | b
      bits += 8
      while bits >= 5
        bits -= 5
        out << alphabet[(value >> bits) & 0x1F]
      end
    end
    out << alphabet[(value << (5 - bits)) & 0x1F] if bits > 0
    out
  end

  def test_nsec3_nodata
    types = {"example." => [T[:SOA], T[:NS], T[:DNSKEY], T[:RRSIG]], "a.example." => [T[:A], T[:RRSIG]]}
    chain = build_chain(["example.", "a.example.", "w.example."], types)
    assert_equal :nodata, Denial.verify_nsec3_denial(chain, "a.example.", T[:TXT], "example.")
    assert_nil Denial.verify_nsec3_denial(chain, "a.example.", T[:A], "example.")
  end

  def test_nsec3_nxdomain
    types = {"example." => [T[:SOA], T[:NS], T[:DNSKEY], T[:RRSIG]], "a.example." => [T[:A], T[:RRSIG]]}
    chain = build_chain(["example.", "a.example.", "w.example."], types)
    assert_equal :nxdomain, Denial.verify_nsec3_denial(chain, "nx.example.", T[:A], "example.")
  end

  def test_nsec3_ds_optout_insecure
    types = {"example." => [T[:SOA], T[:NS], T[:DNSKEY], T[:RRSIG]]}
    chain = build_chain(["example.", "a.example.", "w.example."], types, flags: Denial::OPT_OUT)
    # DS query for an unsigned delegation covered by an opt-out NSEC3 → insecure
    assert_equal :insecure_delegation, Denial.verify_nsec3_denial(chain, "unsigned.example.", T[:DS], "example.")
  end

  def test_nsec3_iterations_cap
    types = {"example." => [T[:SOA]]}
    chain = build_chain(["example.", "a.example."], types)
    limits = Carbuncle::Resolver::Shared::LIMITS_V0.with(nsec3_max_iterations: 1)
    assert_nil Denial.verify_nsec3_denial(chain, "nx.example.", T[:A], "example.", limits: limits)
  end
end
