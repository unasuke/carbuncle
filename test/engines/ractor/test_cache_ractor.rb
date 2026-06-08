# frozen_string_literal: true

require "test_helper"
require_relative "support/ractor_runner"

class TestCacheRactor < Minitest::Test
  CR = Carbuncle::Resolver::Engines::Ractor::CacheRactor
  C = Carbuncle::Resolver::Pure::Cache
  W = Carbuncle::Resolver::Pure::Wire

  def setup
    @runner = RactorRunner.new
  end

  def teardown
    @runner.teardown
  end

  def make_key(name = "example.com.")
    C::Key.new(name_lc: name, qtype: W::TYPE[:A], qclass: W::CLASS_IN)
  end

  def make_entry(rdata: [], ttl: 300)
    C::Entry.new(
      owner: "example.com.", type: W::TYPE[:A], rdata: rdata.freeze,
      ttl: ttl, inserted_at: Process.clock_gettime(Process::CLOCK_MONOTONIC),
      dnssec_state: :indeterminate, rrsig: nil,
      negative: false, negative_soa: nil
    )
  end

  def test_miss_then_iterate
    cache = @runner.register(:cache, CR.spawn(capacity: 100))
    key = make_key
    cache << [:get, key, Ractor.current]
    msg = Ractor.receive
    assert_equal :iterate, msg.first
  end

  def test_concurrent_get_triggers_wait_and_resolved
    cache = @runner.register(:cache, CR.spawn(capacity: 100))
    key = make_key
    cache << [:get, key, Ractor.current]
    iterate_msg = Ractor.receive
    assert_equal :iterate, iterate_msg.first

    # Second requester gets :wait
    waiter = Ractor.new(cache, key) do |c, k|
      c << [:get, k, Ractor.current]
      msg = Ractor.receive
      raise "expected wait" unless msg.first == :wait
      Ractor.receive  # blocks for :resolved
    end
    @runner.register(:waiter, waiter)
    sleep 0.05 # let waiter enqueue

    # Iterator finishes and puts
    entry = make_entry(rdata: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.2.3.4").freeze)])
    cache << [:put, key, entry]

    resolved = waiter.value
    assert_equal :resolved, resolved.first
    assert_equal key, resolved[1]
  end

  def test_subsequent_get_hits_cache
    cache = @runner.register(:cache, CR.spawn(capacity: 100))
    key = make_key
    cache << [:get, key, Ractor.current]
    Ractor.receive # :iterate
    entry = make_entry(rdata: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("5.6.7.8").freeze)])
    cache << [:put, key, entry]

    cache << [:get, key, Ractor.current]
    hit = Ractor.receive
    assert_equal :cache_hit, hit.first
    assert_equal key, hit[1]
  end

  def test_iterate_failed_drains_waiters
    cache = @runner.register(:cache, CR.spawn(capacity: 100))
    key = make_key
    cache << [:get, key, Ractor.current]
    Ractor.receive # :iterate

    waiter = Ractor.new(cache, key) do |c, k|
      c << [:get, k, Ractor.current]
      _wait = Ractor.receive
      Ractor.receive  # :iterate_failed
    end
    @runner.register(:waiter, waiter)
    sleep 0.05

    cache << [:iterate_failed, key]
    msg = waiter.value
    assert_equal :iterate_failed, msg.first
    assert_equal key, msg[1]
  end

  def test_flush_resets_lru_but_keeps_in_flight
    cache = @runner.register(:cache, CR.spawn(capacity: 100))
    key = make_key
    cache << [:get, key, Ractor.current]
    Ractor.receive # :iterate
    entry = make_entry(rdata: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.1.1.1").freeze)])
    cache << [:put, key, entry]
    cache << [:flush]

    cache << [:get, key, Ractor.current]
    msg = Ractor.receive
    assert_equal :iterate, msg.first, "after flush, expected fresh iterate not cache_hit"
  end

  def test_peek_hit_and_miss_without_in_flight
    cache = @runner.register(:cache, CR.spawn(capacity: 100))
    key = make_key
    cache << [:peek, key, Ractor.current]
    assert_equal :peek_miss, Ractor.receive.first

    cache << [:put, key, make_entry(rdata: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.1.1.1").freeze)])]
    cache << [:peek, key, Ractor.current]
    assert_equal :peek_hit, Ractor.receive.first

    # :peek must not register an in-flight entry (unlike :get on a miss).
    cache << [:peek, make_key("absent.example.com."), Ractor.current]
    Ractor.receive
    cache << [:stats, Ractor.current]
    assert_equal 0, Ractor.receive[:in_flight]
  end

  def test_delegation_lookup_returns_closest
    cache = @runner.register(:cache, CR.spawn(capacity: 100))
    cache << [:delegation_lookup, "x.example.com.", Ractor.current]
    assert_nil Ractor.receive[2], "no cached delegation yet"

    ns_key = C::Key.new(name_lc: "example.com.", qtype: W::TYPE[:NS], qclass: W::CLASS_IN)
    ns_entry = C::Entry.new(owner: "example.com.", type: W::TYPE[:NS],
      rdata: [W::RR::NS.new(name: "example.com.", ttl: 3600, nsdname: "ns.example.com.")].freeze,
      ttl: 3600, inserted_at: Process.clock_gettime(Process::CLOCK_MONOTONIC),
      dnssec_state: :indeterminate, rrsig: nil, negative: false, negative_soa: nil)
    cache << [:put, ns_key, ns_entry]

    cache << [:delegation_lookup, "a.b.example.com.", Ractor.current]
    msg = Ractor.receive
    assert_equal :delegation_result, msg.first
    assert_equal "example.com.", msg[2].zone_cut
  end

  def test_put_broadcast_flag_controls_wl_cache_flush
    cache = @runner.register(:cache, CR.spawn(capacity: 100))
    # Stand-in iterator that counts wl_cache_flush broadcasts.
    iter = Ractor.new do
      flushes = 0
      loop do
        m = Ractor.receive
        break if m == :stop
        flushes += 1 if m.is_a?(Array) && m.first == :wl_cache_flush
        m[1] << flushes if m.is_a?(Array) && m.first == :count
      end
    end
    @runner.register(:iter, iter)
    cache << [:set_iterators, [iter]]

    entry = make_entry(rdata: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.1.1.1").freeze)])
    cache << [:put, make_key("a.example.com."), entry]          # legacy 3-element: broadcasts
    cache << [:put, make_key("ns.example.com."), entry, false]  # delegation-style: no broadcast

    cache << [:stats, Ractor.current] # barrier: cache has processed both puts
    Ractor.receive
    sleep 0.05 # let the single broadcast reach the iterator
    iter << [:count, Ractor.current]
    assert_equal 1, Ractor.receive, "only the broadcasting :put should flush wl caches"
  end
end
