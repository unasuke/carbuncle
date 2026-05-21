# frozen_string_literal: true

require "test_helper"

class TestTokenBucket < Minitest::Test
  TB = Carbuncle::Resolver::Engines::Ractor::TokenBucket

  def test_initial_burst_is_full
    b = TB.new(qps: 10.0, burst: 5.0, now: 0.0)
    assert(5.times.all? { b.consume(0.0) })
    refute b.consume(0.0)
  end

  def test_refills_over_time
    b = TB.new(qps: 10.0, burst: 5.0, now: 0.0)
    5.times { b.consume(0.0) }
    refute b.consume(0.0)
    # 1 second later, 10 qps refills 10 tokens but capped at burst=5
    assert b.consume(1.0)
    assert b.consume(1.0)
    assert b.consume(1.0)
    assert b.consume(1.0)
    assert b.consume(1.0)
    refute b.consume(1.0)
  end

  def test_partial_refill
    b = TB.new(qps: 10.0, burst: 5.0, now: 0.0)
    5.times { b.consume(0.0) }
    # 0.5 seconds later, 10 qps refills 5 tokens but capped at burst=5
    assert b.consume(0.5)
    # used 1 of 5, 4 left
    4.times { assert b.consume(0.5) }
    refute b.consume(0.5)
  end
end
