# frozen_string_literal: true

require "test_helper"

# Cache.closest_delegation: find the deepest cached delegation (NS RRset) at or
# above a qname, gathering whatever A/AAAA addresses are cached for its NS names.
# This is what lets each CNAME hop / sidequery start below the root instead of
# re-walking the whole chain (regression: global.console.aws.amazon.com).
class TestCacheDelegation < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  C = Carbuncle::Resolver::Pure::Cache

  def lru
    @lru ||= C::LRU.new(capacity: 100)
  end

  def put_ns(zone, ns_names, ttl: 3600, now: 0.0)
    rrs = ns_names.map { |n| W::RR::NS.new(name: zone, ttl: ttl, nsdname: n) }
    lru.put(
      C::Key.new(name_lc: zone, qtype: W::TYPE[:NS], qclass: W::CLASS_IN),
      C::Entry.new(owner: zone, type: W::TYPE[:NS], rdata: rrs.freeze, ttl: ttl, inserted_at: now,
        dnssec_state: :indeterminate, rrsig: nil, negative: false, negative_soa: nil)
    )
  end

  def put_a(name, ip, ttl: 3600, now: 0.0)
    rr = W::RR::A.new(name: name, ttl: ttl, addr: IPAddr.new(ip).freeze)
    lru.put(
      C::Key.new(name_lc: name, qtype: W::TYPE[:A], qclass: W::CLASS_IN),
      C::Entry.new(owner: name, type: W::TYPE[:A], rdata: [rr].freeze, ttl: ttl, inserted_at: now,
        dnssec_state: :indeterminate, rrsig: nil, negative: false, negative_soa: nil)
    )
  end

  def closest(qname, now: 1.0)
    C.closest_delegation(lru, qname: qname, qclass: W::CLASS_IN, now: now)
  end

  def test_nil_when_nothing_cached
    assert_nil closest("x.example.com.")
  end

  def test_finds_zone_with_addresses
    put_ns("com.", ["ns1.com."])
    put_a("ns1.com.", "192.0.2.1")
    d = closest("foo.bar.com.")
    refute_nil d
    assert_equal "com.", d.zone_cut
    assert_equal ["ns1.com."], d.ns_rrs.map(&:nsdname)
    assert_equal ["192.0.2.1"], d.addr_rrs_by_name["ns1.com."].map { |rr| rr.addr.to_s }
  end

  def test_deepest_wins
    put_ns("com.", ["ns1.com."])
    put_ns("example.com.", ["ns.example.com."])
    assert_equal "example.com.", closest("a.b.example.com.").zone_cut
    assert_equal "com.", closest("other.com.").zone_cut
  end

  def test_qname_itself_is_a_candidate_zone_cut
    put_ns("example.com.", ["ns.example.com."])
    assert_equal "example.com.", closest("example.com.").zone_cut
  end

  def test_root_is_not_walked
    # No cached delegation for any non-root suffix → nil even though root would
    # "match"; the caller falls back to root hints.
    assert_nil closest("anything.")
  end

  def test_addressless_ns_yields_empty_addr_list
    put_ns("example.com.", ["ns.example.com."]) # no A entry for the NS
    d = closest("x.example.com.")
    assert_equal "example.com.", d.zone_cut
    assert_equal [], d.addr_rrs_by_name["ns.example.com."]
  end

  def test_expired_ns_entry_skipped
    put_ns("example.com.", ["ns.example.com."], ttl: 60, now: 0.0)
    put_ns("com.", ["ns1.com."], ttl: 3600, now: 0.0)
    # At now=100 the example.com. NS (ttl 60) is expired; fall back to com.
    assert_equal "com.", closest("x.example.com.", now: 100.0).zone_cut
  end
end
