# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require_relative "support/fiber_helper"

# Phase 3 spec §7 — FiberEngine unit smoke: bind, resolve, blocked, NXDOMAIN,
# CNAME, cache hit, and coalescing (100 concurrent same-key → 1 upstream
# iterate, observed via stats[:cache_misses]).
class TestFiberEngineSmoke < Minitest::Test
  include FiberHelper

  CONCURRENT = 100

  def setup
    @stub = build_example_stub
    @stub.start
    @engine, @port, @thread = start_fiber_engine(stub: @stub)
  end

  def teardown
    stop_fiber_engine(@engine, @thread)
    @stub.stop
  end

  def test_resolves_a_record
    r = ask(@port, "concurrent.example.com.", W::TYPE[:A])
    refute_nil r
    assert_equal W::RCODE[:noerror], r.header.rcode
    addrs = r.answers.select { |rr| rr.is_a?(W::RR::A) }.map { |rr| rr.addr.to_s }
    assert_includes addrs, "203.0.113.42"
  end

  def test_blocked_returns_nxdomain
    r = ask(@port, "blocked.example.com.", W::TYPE[:A])
    refute_nil r
    assert_equal W::RCODE[:nxdomain], r.header.rcode
  end

  def test_nonexistent_returns_nxdomain
    r = ask(@port, "nope.example.com.", W::TYPE[:A])
    refute_nil r
    assert_equal W::RCODE[:nxdomain], r.header.rcode
  end

  def test_cname_chain_followed
    r = ask(@port, "cname.example.com.", W::TYPE[:A])
    refute_nil r
    assert_equal W::RCODE[:noerror], r.header.rcode
    assert(r.answers.any? { |rr| rr.is_a?(W::RR::CNAME) }, "expected CNAME in answer chain")
    addrs = r.answers.select { |rr| rr.is_a?(W::RR::A) }.map { |rr| rr.addr.to_s }
    assert_includes addrs, "203.0.113.10"
  end

  def test_cache_hit_on_second_query
    ask(@port, "host.example.com.", W::TYPE[:A])
    before = @engine.stats[:cache_hits] || 0
    ask(@port, "host.example.com.", W::TYPE[:A])
    after = @engine.stats[:cache_hits] || 0
    assert_operator after, :>, before, "second identical query should be a cache hit"
  end

  def test_stats_shape
    ask(@port, "host.example.com.", W::TYPE[:A])
    st = @engine.stats
    assert_equal "fiber", st[:engine]
    assert_operator st[:uptime_sec], :>=, 0.0
    assert_operator st[:queries_received], :>=, 1
    refute st.key?(:ractor_died), "fiber stats must not carry the Ractor-only :ractor_died key"
  end

  def test_coalescing_single_upstream_iterate
    misses_before = @engine.stats[:cache_misses] || 0
    threads = CONCURRENT.times.map do
      Thread.new do
        ask(@port, "concurrent.example.com.", W::TYPE[:A], timeout: 8)
      rescue
        nil
      end
    end
    results = threads.map(&:value)
    answered = results.count { |r| r && r.header.rcode == W::RCODE[:noerror] && !r.answers.empty? }
    misses_after = @engine.stats[:cache_misses] || 0

    assert_operator answered, :>=, CONCURRENT - 5, "expected ~all concurrent queries answered, got #{answered}"
    assert_operator(misses_after - misses_before, :<=, 5,
      "coalescing: expected ~1 upstream iterate, got cache_misses delta=#{misses_after - misses_before}")
  end
end
