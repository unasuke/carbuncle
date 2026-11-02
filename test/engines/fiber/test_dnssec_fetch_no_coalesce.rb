# frozen_string_literal: true

require "test_helper"
require "async"

# Phase 6 B-5 follow-up (automated security review): with DNSSEC on, the leader
# of a client-question miss keeps its coalescing slot open until validation
# ends. A DNSSEC fetch for the same key (asking for a zone's DNSKEY makes the
# Chain fetch that DNSKEY) must not join that slot, or the query waits on
# itself forever.
class TestFiberDnssecFetchNoCoalesce < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  C = Carbuncle::Resolver::Pure::Cache
  F = Carbuncle::Resolver::Engines::Fiber
  S = Carbuncle::Resolver::Shared

  # Just enough engine for Iterator#run_state_machine: no root hints, so a
  # resolution fails fast once it gets past the cache.
  class FakeEngine
    attr_reader :cache, :limits

    def initialize(cache)
      @cache = cache
      @limits = S::LIMITS_V0.with(total_resolve_timeout_ms: 1000, upstream_timeout_ms: 100)
    end

    def root_hints = []
    def incr(_key) = nil
    def forwarding? = false
    def adot = nil
    def dnssec_enabled? = true
    def telemetry_event(*) = nil
    def log(*) = nil
  end

  def test_a_fetch_for_the_leaders_own_key_does_not_wait_on_it
    Async do |task|
      cache = F::Cache.new(capacity: 10)
      iterator = F::Iterator.new(engine: FakeEngine.new(cache))
      key = C::Key.new(name_lc: "example.", qtype: W::TYPE[:DNSKEY], qclass: W::CLASS_IN)
      assert_equal [:iterate], cache.lookup(key, now: 0.0), "the client's leader now holds the slot"

      resolve_message, = iterator.send(:dnssec_callables, 0, Process.clock_gettime(Process::CLOCK_MONOTONIC) + 1.0)
      msg = task.with_timeout(3) { resolve_message.call("example.", W::TYPE[:DNSKEY]) }
      refute_nil msg, "the fetch returned instead of waiting on the leader's slot"

      assert_equal :wait, cache.lookup(key, now: 0.0).first, "and the leader still owns its slot"
    end.wait
  end
end
