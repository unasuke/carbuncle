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
end
