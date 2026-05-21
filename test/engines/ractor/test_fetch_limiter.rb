# frozen_string_literal: true

require "test_helper"
require_relative "support/ractor_runner"

class TestFetchLimiter < Minitest::Test
  FL = Carbuncle::Resolver::Engines::Ractor::FetchLimiter

  def setup
    @runner = RactorRunner.new
  end

  def teardown
    @runner.teardown
  end

  def test_grants_up_to_limit
    fl = @runner.register(:fl, FL.spawn(limit: 2))
    2.times { fl << [:acquire, "10.0.0.1", Ractor.current] }
    msg1 = Ractor.receive
    msg2 = Ractor.receive
    assert_equal [:granted, "10.0.0.1"], msg1
    assert_equal [:granted, "10.0.0.1"], msg2
  end

  def test_third_request_waits_until_release
    fl = @runner.register(:fl, FL.spawn(limit: 2))
    3.times { fl << [:acquire, "10.0.0.2", Ractor.current] }
    Ractor.receive # 1
    Ractor.receive # 2
    # 3rd hasn't been granted yet (still queued).
    fl << [:stats, Ractor.current]
    stats = Ractor.receive
    assert_equal 2, stats[:counts]["10.0.0.2"]
    assert_equal 1, stats[:waiters]["10.0.0.2"]

    fl << [:release, "10.0.0.2"]
    granted = Ractor.receive
    assert_equal [:granted, "10.0.0.2"], granted
  end

  def test_release_with_no_waiter_just_decrements
    fl = @runner.register(:fl, FL.spawn(limit: 4))
    fl << [:acquire, "10.0.0.3", Ractor.current]
    Ractor.receive
    fl << [:release, "10.0.0.3"]
    fl << [:stats, Ractor.current]
    stats = Ractor.receive
    assert_equal 0, stats[:counts]["10.0.0.3"]
  end
end
