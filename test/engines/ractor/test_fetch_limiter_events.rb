# frozen_string_literal: true

require "test_helper"
require_relative "support/ractor_runner"

# Phase 2 spec §6.2 / Q20 — verify FetchLimiter emits the two debug-level
# fetch_limiter.* telemetry events (queued / released) when a telemetry Ractor
# reference is configured. The spy-receiver-Ractor pattern from
# test_cache_events.rb is reused; the spy collects every message and the test
# drains its value and asserts the events are present.
#
# Requesters are the main Ractor (Ractor.current). Because Ractor.current is
# shared across Minitest methods in one process, every expected [:granted]
# reply must be drained with Ractor.receive so it does not leak into a later
# test's inbox (mirrors test_fetch_limiter.rb).
#
# Payload shape mirrors Phase 2 spec §6.2 table. addr is the NS IP only (no
# port); see iterator.rb#unwrap_addr.
class TestFetchLimiterEvents < Minitest::Test
  FL = Carbuncle::Resolver::Engines::Ractor::FetchLimiter

  def setup
    @runner = RactorRunner.new
    @spy = @runner.register(:spy, build_spy)
  end

  def teardown
    @runner.teardown
  end

  def test_queued_emits_with_increasing_depth_and_no_event_on_immediate_grant
    fl = @runner.register(:fl, FL.spawn(limit: 1, telemetry: @spy))
    3.times { fl << [:acquire, "10.0.0.1", Ractor.current] }
    Ractor.receive # 1st acquire granted immediately; drain it

    events = drain_events
    queued = events.select { |e| e[2] == "fetch_limiter.queued" }
    assert_equal 2, queued.length,
      "expected exactly 2 fetch_limiter.queued (none for the immediate grant); saw: #{events.map { |e| e[2] }.inspect}"
    assert_equal ["10.0.0.1", "10.0.0.1"], queued.map { |e| e[3][:ns_addr] }
    assert_equal [1, 2], queued.map { |e| e[3][:queue_depth_at_event] }
  end

  def test_release_with_waiter_emits_released
    fl = @runner.register(:fl, FL.spawn(limit: 1, telemetry: @spy))
    2.times { fl << [:acquire, "10.0.0.2", Ractor.current] }
    Ractor.receive # 1st granted; 2nd is queued

    fl << [:release, "10.0.0.2"]
    Ractor.receive # release hands the slot to the queued waiter; drain it

    events = drain_events
    released = events.select { |e| e[2] == "fetch_limiter.released" }
    assert_equal 1, released.length,
      "expected exactly 1 fetch_limiter.released; saw: #{events.map { |e| e[2] }.inspect}"
    assert_equal "10.0.0.2", released.first[3][:ns_addr]
  end

  def test_release_without_waiter_still_emits_released
    fl = @runner.register(:fl, FL.spawn(limit: 4, telemetry: @spy))
    fl << [:acquire, "10.0.0.3", Ractor.current]
    Ractor.receive # granted; drain it
    fl << [:release, "10.0.0.3"] # counts 1 -> 0, no waiters

    events = drain_events
    released = events.select { |e| e[2] == "fetch_limiter.released" }
    assert_equal 1, released.length,
      "released must fire unconditionally on :release even with no waiter; saw: #{events.map { |e| e[2] }.inspect}"
    assert_equal "10.0.0.3", released.first[3][:ns_addr]
  end

  def test_no_telemetry_emits_nothing_and_does_not_crash
    fl = @runner.register(:fl, FL.spawn(limit: 2)) # no telemetry: kwarg
    fl << [:acquire, "10.0.0.4", Ractor.current]
    assert_equal [:granted, "10.0.0.4"], Ractor.receive
    fl << [:release, "10.0.0.4"]
    fl << [:stats, Ractor.current]
    stats = Ractor.receive
    assert_equal 0, stats[:counts]["10.0.0.4"]
  end

  private

  # Receive-then-collect Ractor; returns its accumulated message array via
  # `.value` once `:stop` arrives.
  def build_spy
    ::Ractor.new do
      msgs = []
      loop do
        m = ::Ractor.receive
        break if m == :stop
        msgs << m
      end
      msgs
    end
  end

  # Same drain trick as test_cache_events.rb: settle, stop the spy, read its
  # value, and remove it from the runner so teardown does not double-stop.
  def drain_events
    sleep 0.1
    @spy << :stop
    msgs = @spy.value
    @runner.instance_variable_get(:@ractors).reject! { |(name, _)| name == :spy }
    msgs.select { |m| m.is_a?(Array) && m.first == :event }
  end
end
