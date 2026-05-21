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
end
