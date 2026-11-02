# frozen_string_literal: true

require "test_helper"
require "socket"
require "tmpdir"

# The other engine tests start the engine on a background Thread, so the
# test's own thread stays alive next to it. exe/carbuncle-resolver runs
# Engine#start on the main thread, where it waits for a stop signal. With no
# telemetry DB there is no other thread in the main Ractor, and a wait that
# Ruby counts as sleeping forever gets the process killed with "No live
# threads left. Deadlock?" (a signal trap does not count as something that
# could wake it). Only the real executable covers that.
class TestRactorExeSignalStop < Minitest::Test
  ROOT = File.expand_path("../../..", __dir__)

  def test_runs_without_a_telemetry_db_until_sigterm_then_stops_cleanly
    Dir.mktmpdir do |dir|
      config = File.join(dir, "resolver.yaml")
      File.write(config, <<~YAML)
        engine: ractor
        listen:
          udp: ["127.0.0.1:#{pick_ephemeral_port}"]
        control:
          ipc_socket: #{File.join(dir, "control.sock")}
      YAML
      stderr = File.join(dir, "stderr")
      out, w = IO.pipe
      pid = Process.spawn(RbConfig.ruby, "-I#{ROOT}/lib", "#{ROOT}/exe/carbuncle-resolver",
        "--config", config, "--workers", "1", "--iterators", "1",
        in: File::NULL, out: w, err: stderr)
      w.close

      assert read_until(out, '"driver.started"'), "never started: #{File.read(stderr)[0, 300]}"
      sleep 0.5 # the deadlock killed the process within milliseconds of driver.started
      assert_nil Process.wait2(pid, Process::WNOHANG), "exited before SIGTERM: #{File.read(stderr)[0, 300]}"

      # ADR-066: SIGHUP's default action would end the process. The Ractor
      # engine cannot reload the trust anchor, so it warns and keeps running.
      Process.kill(:HUP, pid)
      assert read_until(out, '"driver.reload_unsupported"'), "SIGHUP was not turned into a warning"
      assert_nil Process.wait2(pid, Process::WNOHANG), "exited on SIGHUP: #{File.read(stderr)[0, 300]}"

      Process.kill(:TERM, pid)
      status = wait_for_exit(pid, timeout: 10)
      assert status, "still running 10s after SIGTERM"
      pid = nil
      assert status.success?, "exit status #{status.exitstatus}: #{File.read(stderr)[0, 300]}"
      # The last events go through the telemetry Ractor; with no DB there was
      # nothing to wait for, so the process exited before it wrote them.
      assert read_until(out, '"driver.stopped"'), "driver.stopped was not logged"
    ensure
      if pid
        Process.kill(:KILL, pid)
        Process.wait(pid)
      end
      out&.close
    end
  end

  private

  def pick_ephemeral_port
    s = UDPSocket.new
    s.bind("127.0.0.1", 0)
    s.addr[1]
  ensure
    s&.close
  end

  # Reads lines until one contains needle; false on EOF or after timeout.
  def read_until(io, needle, timeout: 20)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      left = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      return false if left <= 0 || !io.wait_readable(left)
      line = io.gets or return false
      return true if line.include?(needle)
    end
  end

  def wait_for_exit(pid, timeout:)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      _, status = Process.wait2(pid, Process::WNOHANG)
      return status if status
      sleep 0.05
    end
    nil
  end
end
