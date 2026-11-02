# frozen_string_literal: true

require "test_helper"
require "async"

# Phase 6 spec C-3 (R-28): the FiberEngine caps in-flight queries per
# authoritative IP at limits.per_ns_inflight, like the Ractor FetchLimiter.
# A wait for a slot is bounded; past it the server counts as busy.
class TestFiberFetchLimiter < Minitest::Test
  FL = Carbuncle::Resolver::Engines::Fiber::FetchLimiter

  def test_runs_the_block_and_returns_its_value
    limiter = FL.new(limit: 2)
    result = Async { limiter.with_slot("192.0.2.1", 1.0) { :answer } }.wait
    assert_equal :answer, result
  end

  def test_caps_concurrency_per_ip
    limiter = FL.new(limit: 2)
    peak = 0
    running = 0
    Async do |task|
      4.times.map do
        task.async do
          limiter.with_slot("192.0.2.1", 5.0) do
            running += 1
            peak = [peak, running].max
            sleep 0.05
            running -= 1
          end
        end
      end.each(&:wait)
    end.wait
    assert_equal 2, peak
  end

  def test_other_ips_are_not_held_up
    limiter = FL.new(limit: 1)
    order = []
    Async do |task|
      slow = task.async do
        limiter.with_slot("192.0.2.1", 5.0) do
          sleep 0.2
          order << :slow
        end
      end
      fast = task.async { limiter.with_slot("192.0.2.2", 5.0) { order << :fast } }
      [slow, fast].each(&:wait)
    end.wait
    assert_equal [:fast, :slow], order
  end

  def test_a_slot_that_does_not_free_in_time_reports_busy
    limiter = FL.new(limit: 1)
    result = nil
    Async do |task|
      holder = task.async { limiter.with_slot("192.0.2.1", 5.0) { sleep 0.5 } }
      sleep 0.01
      result = limiter.with_slot("192.0.2.1", 0.05) { :ran }
      holder.wait
    end.wait
    assert_equal FL::BUSY, result
  end

  def test_slot_is_released_when_the_block_raises
    limiter = FL.new(limit: 1)
    Async do
      assert_raises(RuntimeError) { limiter.with_slot("192.0.2.1", 1.0) { raise "boom" } }
      assert_equal :again, limiter.with_slot("192.0.2.1", 0.1) { :again }
    end.wait
  end

  def test_idle_entries_are_evicted_past_max_servers
    limiter = FL.new(limit: 1, max_servers: 3)
    Async do
      5.times { |i| limiter.with_slot("192.0.2.#{i}", 1.0) { nil } }
    end.wait
    assert_operator limiter.size, :<=, 3
  end

  # Automated security review of the C-3 commit: eviction must never drop the
  # semaphore a caller is about to use, or the next caller for that IP gets a
  # fresh one and the cap doubles.
  def test_eviction_keeps_the_ip_in_use
    limiter = FL.new(limit: 1, max_servers: 1)
    peak = 0
    running = 0
    Async do |task|
      a = task.async do
        limiter.with_slot("192.0.2.1", 5.0) do
          running += 1
          peak = [peak, running].max
          sleep 0.1
          running -= 1
        end
      end
      sleep 0.01
      limiter.with_slot("192.0.2.9", 1.0) { nil } # forces an eviction pass
      b = task.async do
        limiter.with_slot("192.0.2.1", 5.0) do
          running += 1
          peak = [peak, running].max
          running -= 1
        end
      end
      [a, b].each(&:wait)
    end.wait
    assert_equal 1, peak
  end
end
