# frozen_string_literal: true

require "test_helper"
require_relative "support/ractor_runner"

class TestTelemetryRactor < Minitest::Test
  TR = Carbuncle::Resolver::Engines::Ractor::TelemetryRactor

  def setup
    @runner = RactorRunner.new
  end

  def teardown
    @runner.teardown
  end

  def test_increment_and_dump
    tel = @runner.register(:tel, TR.spawn(level: :error))
    tel << [:increment, :queries_received]
    tel << [:increment, :queries_received]
    tel << [:increment, :queries_blocked]
    tel << [:dump, Ractor.current]
    snap = Ractor.receive
    assert_equal 2, snap[:queries_received]
    assert_equal 1, snap[:queries_blocked]
    assert snap.key?(:_uptime_sec)
  end

  def test_counter_set_overrides
    tel = @runner.register(:tel, TR.spawn(level: :error))
    tel << [:increment, :cache_size_estimated]
    tel << [:counter_set, :cache_size_estimated, 42]
    tel << [:dump, Ractor.current]
    snap = Ractor.receive
    assert_equal 42, snap[:cache_size_estimated]
  end

  # Phase 4 (ADR-041) — DNSSEC tally: dnssec_observe accumulates per hour and is
  # shipped to the relay target on the rollup relay.
  def test_dnssec_observe_accumulates_and_relays_on_rollup
    # With a relay target, the telemetry Ractor accumulates the tally and ships
    # it alongside the rollup. Ractor.current acts as the relay target.
    tel = @runner.register(:tel, TR.spawn(level: :error, db_enabled: true, main_ractor: Ractor.current))
    hour = 3_600_000
    tel << [:dnssec_observe, hour + 1000, "secure"]
    tel << [:dnssec_observe, hour + 2000, "secure"]
    tel << [:dnssec_observe, hour + 3000, "bogus"]
    tel << [:rollup_now, hour, false]

    msg = Ractor.receive
    assert_equal [:rollup, hour, false], msg[0, 3]
    assert_equal({"secure" => 2, "bogus" => 1}, msg[3])
  end

  # Phase 6 spec F-1 (R-33): blocked_only allow rows are tallied per hour and
  # shipped as the rollup relay's 6th element.
  def test_skipped_observe_accumulates_and_relays_on_rollup
    tel = @runner.register(:tel, TR.spawn(level: :error, db_enabled: true, main_ractor: Ractor.current))
    hour = 3_600_000
    tel << [:skipped_observe, hour + 1000, true, 2.0]
    tel << [:skipped_observe, hour + 2000, false, 4.0]
    tel << [:rollup_now, hour, false]

    msg = Ractor.receive
    assert_equal [:rollup, hour, false], msg[0, 3]
    assert_equal({total: 2, cached: 1, latency_sum_ms: 6.0}, msg[5])
  end

  def test_dnssec_observe_discarded_without_relay_target
    # db_enabled defaults to false, so there is no relay target: dnssec_observe
    # must be dropped (not accumulated unboundedly) and the Ractor stays healthy.
    tel = @runner.register(:tel, TR.spawn(level: :error))
    tel << [:dnssec_observe, 3_600_000 + 1000, "secure"]
    tel << [:rollup_now, 3_600_000, false]
    tel << [:dump, Ractor.current]
    snap = Ractor.receive
    assert snap.key?(:_uptime_sec), "Ractor remains responsive after discarded observes"
  end
end
