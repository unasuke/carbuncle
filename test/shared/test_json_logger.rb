# frozen_string_literal: true

require "test_helper"

class TestJsonLogger < Minitest::Test
  L = Carbuncle::Resolver::Shared::JsonLogger

  # Under systemd, stdout is a socket to journald, and Ruby buffers an IO that
  # is not a terminal: a line would sit in the ~8 KB write buffer until it
  # filled or the process exited, and be lost if the process died. A pipe
  # writer with sync turned off behaves the same way.
  def test_a_line_reaches_a_buffered_pipe_without_waiting_for_more_output
    r, w = IO.pipe
    w.sync = false
    L.new(io: w).info("driver.started", engine: "fiber")
    assert r.wait_readable(1), "the line is still in the IO's write buffer"
    line = JSON.parse(r.read_nonblock(4096))
    assert_equal "driver.started", line["event"]
    assert_equal({"engine" => "fiber"}, line["payload"])
  ensure
    w&.close # before r: closing w flushes anything still buffered into the pipe
    r&.close
  end
end
