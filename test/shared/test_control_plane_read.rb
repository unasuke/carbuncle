# frozen_string_literal: true

require "test_helper"
require "socket"

# Phase 6 spec C-5 (R-36): the control plane reads a request line under one
# deadline for the whole line (not just its first byte) and refuses lines
# longer than MAX_REQUEST_BYTES. Bytes read past a newline are kept in the
# caller's buffer for the next line, since the auth line and the request
# usually arrive in one segment.
class TestControlPlaneRead < Minitest::Test
  SP = Carbuncle::Resolver::Shared::ControlPlane

  def setup
    @a, @b = UNIXSocket.pair
  end

  def teardown
    [@a, @b].each do |s|
      s.close
    rescue
      nil
    end
  end

  def test_reads_two_lines_sent_together
    @a.write("auth: Bearer x\n{\"method\":\"stats\"}\n")
    buf = +""
    assert_equal "auth: Bearer x\n", SP.gets_with_timeout(@b, 1.0, buf)
    assert_equal "{\"method\":\"stats\"}\n", SP.gets_with_timeout(@b, 1.0, buf)
  end

  def test_a_line_trickled_past_the_deadline_is_abandoned
    writer = Thread.new do
      "auth: Bearer x".each_char do |c|
        @a.write(c)
        sleep 0.05
      end
    rescue IOError, Errno::EPIPE
      nil
    end
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_nil SP.gets_with_timeout(@b, 0.3, +"")
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 1.0
  ensure
    writer&.kill
  end

  def test_an_overlong_line_is_refused
    @a.write("x" * (SP::MAX_REQUEST_BYTES + 10))
    assert_nil SP.gets_with_timeout(@b, 1.0, +"")
  end

  def test_eof_before_newline_is_nil
    @a.write("partial")
    @a.close
    assert_nil SP.gets_with_timeout(@b, 1.0, +"")
  end
end
