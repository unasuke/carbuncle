# frozen_string_literal: true

require "test_helper"
require_relative "support/ractor_runner"

# Phase 2 spec §6.2 / Q20 — verify CacheRactor emits the five cache.*
# telemetry events (hit / miss / coalesced / put / evict) when a telemetry
# Ractor reference is configured. We swap the real TelemetryRactor for a
# minimal "spy" Ractor that just collects every message it receives; the
# test then drains the spy's value and asserts the events are present.
#
# Payload shape mirrors openapi.yaml / Phase 2 spec §6.2.
class TestCacheEvents < Minitest::Test
  CR = Carbuncle::Resolver::Engines::Ractor::CacheRactor
  C = Carbuncle::Resolver::Pure::Cache
  W = Carbuncle::Resolver::Pure::Wire

  def setup
    @runner = RactorRunner.new
    @spy = @runner.register(:spy, build_spy)
  end

  def teardown
    @runner.teardown
  end

  def test_get_on_empty_emits_cache_miss
    cache = @runner.register(:cache, CR.spawn(capacity: 100, telemetry: @spy))
    key = make_key("a.example.")
    cache << [:get, key, Ractor.current]
    Ractor.receive # :iterate

    events = drain_events
    miss = events.find { |e| e[2] == "cache.miss" }
    refute_nil miss, "cache.miss not emitted; saw: #{events.map { |e| e[2] }.inspect}"
    assert_equal "a.example.", miss[3][:name]
    assert_equal W::TYPE[:A], miss[3][:qtype]
    assert_equal W::CLASS_IN, miss[3][:qclass]
  end

  def test_put_then_get_emits_cache_put_and_cache_hit
    cache = @runner.register(:cache, CR.spawn(capacity: 100, telemetry: @spy))
    key = make_key("b.example.")
    cache << [:get, key, Ractor.current]
    Ractor.receive # :iterate
    cache << [:put, key, make_entry(ttl: 60)]
    cache << [:get, key, Ractor.current]
    Ractor.receive # :cache_hit

    events = drain_events
    names = events.map { |e| e[2] }
    assert_includes names, "cache.put"
    assert_includes names, "cache.hit"
    put_payload = events.find { |e| e[2] == "cache.put" }[3]
    assert_equal 60, put_payload[:ttl], "cache.put payload includes entry TTL"
    hit_payload = events.find { |e| e[2] == "cache.hit" }[3]
    assert_equal "b.example.", hit_payload[:name]
  end

  def test_concurrent_get_emits_cache_coalesced_with_waiter_count
    cache = @runner.register(:cache, CR.spawn(capacity: 100, telemetry: @spy))
    key = make_key("c.example.")
    cache << [:get, key, Ractor.current]
    Ractor.receive # :iterate (first requester)

    waiter = Ractor.new(cache, key) do |c, k|
      c << [:get, k, Ractor.current]
      Ractor.receive # :wait
      Ractor.receive # :resolved (after :put)
    end
    @runner.register(:waiter, waiter)
    sleep 0.1
    cache << [:put, key, make_entry]
    waiter.value

    events = drain_events
    coalesced = events.find { |e| e[2] == "cache.coalesced" }
    refute_nil coalesced
    assert_equal "c.example.", coalesced[3][:name]
    assert_operator coalesced[3][:waiter_count], :>=, 1
  end

  def test_capacity_overflow_emits_cache_evict
    # capacity 2, insert 3 distinct keys -> 1 evict on the third put
    cache = @runner.register(:cache, CR.spawn(capacity: 2, telemetry: @spy))
    3.times do |i|
      k = make_key("k#{i}.example.")
      cache << [:get, k, Ractor.current]
      Ractor.receive
      cache << [:put, k, make_entry]
    end

    events = drain_events
    evict = events.find { |e| e[2] == "cache.evict" }
    refute_nil evict, "expected cache.evict; saw: #{events.map { |e| e[2] }.inspect}"
    assert_operator evict[3][:count], :>=, 1
  end

  def test_no_telemetry_emits_nothing_and_does_not_crash
    cache = @runner.register(:cache, CR.spawn(capacity: 100)) # no telemetry: kwarg
    key = make_key("d.example.")
    cache << [:get, key, Ractor.current]
    assert_equal :iterate, Ractor.receive.first
    cache << [:put, key, make_entry]
    cache << [:get, key, Ractor.current]
    assert_equal :cache_hit, Ractor.receive.first
  end

  private

  # Receive-then-collect Ractor; returns its accumulated message array via
  # `r.value` once `:stop` arrives (RactorRunner sends :stop in teardown).
  def build_spy
    Ractor.new do
      msgs = []
      loop do
        m = Ractor.receive
        break if m == :stop
        msgs << m
      end
      msgs
    end
  end

  # Drain the spy mid-test by stopping the spy and reading its value, then
  # re-register a fresh spy if more events need to be observed. Because each
  # test method spawns one cache, we drain at the end and check the full
  # picture in one shot.
  def drain_events
    # Stopping the spy and reading .value would be permanent; for the simple
    # case where the test asserts at the end, just let the spy keep
    # collecting and read after a brief settle. We use a side-channel:
    # poll the cache to confirm the previous events have been delivered.
    sleep 0.1
    # Send a sentinel and read everything up to it from a fresh spy snapshot
    # via a probe: register a duplicate spy that just receives nothing, then
    # stop the original spy via the RactorRunner teardown path.
    #
    # Simpler approach: stop the spy here, read its value, register a no-op
    # replacement so teardown does not double-stop.
    @spy << :stop
    msgs = @spy.value
    @runner.instance_variable_get(:@ractors).reject! { |(name, _)| name == :spy }
    msgs.select { |m| m.is_a?(Array) && m.first == :event }
  end

  def make_key(name)
    C::Key.new(name_lc: name, qtype: W::TYPE[:A], qclass: W::CLASS_IN)
  end

  def make_entry(ttl: 300)
    C::Entry.new(
      owner: "example.com.", type: W::TYPE[:A],
      rdata: [W::RR::A.new(name: "example.com.", ttl: ttl, addr: IPAddr.new("1.2.3.4").freeze)].freeze,
      ttl: ttl, inserted_at: Process.clock_gettime(Process::CLOCK_MONOTONIC),
      dnssec_state: :indeterminate, rrsig: nil,
      negative: false, negative_soa: nil
    )
  end
end
