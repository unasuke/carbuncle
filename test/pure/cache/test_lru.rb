# frozen_string_literal: true

require "test_helper"

class TestCacheLRU < Minitest::Test
  C = Carbuncle::Resolver::Pure::Cache
  W = Carbuncle::Resolver::Pure::Wire

  def make_entry(ttl: 60, inserted_at: 100.0, dnssec_state: :indeterminate, negative: false, negative_soa: nil)
    C::Entry.new(
      owner: "example.com.",
      type: W::TYPE[:A],
      rdata: [].freeze,
      ttl: ttl,
      inserted_at: inserted_at,
      dnssec_state: dnssec_state,
      rrsig: nil,
      negative: negative,
      negative_soa: negative_soa
    )
  end

  def make_key(name = "example.com.")
    C::Key.new(name_lc: name, qtype: W::TYPE[:A], qclass: W::CLASS_IN)
  end

  def test_capacity_evicts_oldest
    lru = C::LRU.new(capacity: 2)
    k1 = make_key("a.example.com.")
    k2 = make_key("b.example.com.")
    k3 = make_key("c.example.com.")
    lru.put(k1, make_entry)
    lru.put(k2, make_entry)
    lru.put(k3, make_entry)
    assert_equal 2, lru.size
    assert_nil lru.get(k1)
    refute_nil lru.get(k2)
    refute_nil lru.get(k3)
  end

  def test_get_promotes_to_recently_used
    lru = C::LRU.new(capacity: 2)
    k1 = make_key("a.example.com.")
    k2 = make_key("b.example.com.")
    k3 = make_key("c.example.com.")
    lru.put(k1, make_entry)
    lru.put(k2, make_entry)
    lru.get(k1) # touch k1
    lru.put(k3, make_entry)
    refute_nil lru.get(k1)
    assert_nil lru.get(k2)
    refute_nil lru.get(k3)
  end

  def test_get_lazy_expire
    lru = C::LRU.new(capacity: 5)
    k = make_key
    lru.put(k, make_entry(ttl: 10, inserted_at: 100.0))
    refute_nil lru.get(k, now: 105.0)
    assert_nil lru.get(k, now: 200.0)
    assert_equal 0, lru.size
  end

  def test_put_overwrites_existing
    lru = C::LRU.new(capacity: 5)
    k = make_key
    lru.put(k, make_entry(ttl: 60))
    lru.put(k, make_entry(ttl: 120))
    assert_equal 120, lru.get(k).ttl
    assert_equal 1, lru.size
  end

  def test_evict_expired_scans_all
    lru = C::LRU.new(capacity: 5)
    lru.put(make_key("a.example.com."), make_entry(ttl: 10, inserted_at: 100.0))
    lru.put(make_key("b.example.com."), make_entry(ttl: 200, inserted_at: 100.0))
    lru.put(make_key("c.example.com."), make_entry(ttl: 10, inserted_at: 100.0))
    evicted = lru.evict_expired(150.0)
    assert_equal 2, evicted
    assert_equal 1, lru.size
  end

  def test_negative_entry_with_soa
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600,
      mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    lru = C::LRU.new(capacity: 5)
    k = make_key("nx.example.com.")
    e = make_entry(ttl: 300, inserted_at: 100.0, negative: true, negative_soa: soa)
    lru.put(k, e)
    got = lru.get(k, now: 200.0)
    refute_nil got
    assert_equal true, got.negative
    assert_equal soa, got.negative_soa
    assert_nil lru.get(k, now: 1000.0)
  end

  def test_accept_indeterminate_false_rejects_put
    lru = C::LRU.new(capacity: 5, accept_indeterminate: false)
    k = make_key
    lru.put(k, make_entry(dnssec_state: :indeterminate))
    assert_nil lru.get(k)
  end

  def test_accept_indeterminate_false_allows_secure
    lru = C::LRU.new(capacity: 5, accept_indeterminate: false)
    k = make_key
    lru.put(k, make_entry(dnssec_state: :secure))
    refute_nil lru.get(k)
  end

  # Phase 6 spec B-6 (R-16): glue ranks below an answer (RFC 2181 §5.4.1).
  def test_glue_does_not_replace_a_live_answer
    lru = Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: 10)
    key = Carbuncle::Resolver::Pure::Cache::Key.new(name_lc: "ns.example.", qtype: 1, qclass: 1)
    answer = rank_entry(:answer, "192.0.2.1", 0.0)
    lru.put(key, answer)
    assert_equal 0, lru.put(key, rank_entry(:glue, "198.51.100.66", 1.0))
    assert_equal answer, lru.get(key, now: 1.0)
  end

  def test_answer_replaces_glue
    lru = Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: 10)
    key = Carbuncle::Resolver::Pure::Cache::Key.new(name_lc: "ns.example.", qtype: 1, qclass: 1)
    lru.put(key, rank_entry(:glue, "198.51.100.66", 0.0))
    answer = rank_entry(:answer, "192.0.2.1", 1.0)
    lru.put(key, answer)
    assert_equal answer, lru.get(key, now: 1.0)
  end

  def test_glue_replaces_an_expired_answer
    lru = Carbuncle::Resolver::Pure::Cache::LRU.new(capacity: 10)
    key = Carbuncle::Resolver::Pure::Cache::Key.new(name_lc: "ns.example.", qtype: 1, qclass: 1)
    lru.put(key, rank_entry(:answer, "192.0.2.1", 0.0))
    glue = rank_entry(:glue, "198.51.100.66", 120.0)
    lru.put(key, glue)
    assert_equal glue, lru.get(key, now: 120.0)
  end

  def rank_entry(rank, addr, at)
    Carbuncle::Resolver::Pure::Cache::Entry.new(
      owner: "ns.example.", type: 1,
      rdata: [Carbuncle::Resolver::Pure::Wire::RR::A.new(name: "ns.example.", ttl: 60, addr: IPAddr.new(addr))],
      ttl: 60, inserted_at: at, dnssec_state: :indeterminate, rrsig: nil, negative: false, negative_soa: nil, rank: rank
    )
  end
end
