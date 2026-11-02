# frozen_string_literal: true

require "test_helper"
require "socket"
require "tmpdir"

# Phase 6 spec F-5: the blocklists are first read inside Config.build, before
# the engine has a logger, so the startup load reported nothing it dropped;
# only reloads did. The tests of Policy.load call it directly and could not
# see that. Only the real executable covers the startup path.
class TestFiberExePolicyLog < Minitest::Test
  ROOT = File.expand_path("../../..", __dir__)

  def test_the_startup_load_reports_dropped_lines_at_the_configured_level
    Dir.mktmpdir do |dir|
      blocklist = File.join(dir, "hosts.txt")
      File.write(blocklist, "0.0.0.0 ads.example.com\n0.0.0.0 bücher.example\n0.0.0.0 foo*.bad.example\n")
      config = File.join(dir, "resolver.yaml")
      File.write(config, <<~YAML)
        listen:
          udp: ["127.0.0.1:#{pick_ephemeral_port}"]
        control:
          ipc_socket: #{File.join(dir, "control.sock")}
        logging:
          level: info
        policy:
          blocklists:
            - {type: hosts, path: #{blocklist}}
      YAML
      stderr = File.join(dir, "stderr")
      out, w = IO.pipe
      # --log-level wins over logging.level, as it does for the engine.
      pid = Process.spawn(RbConfig.ruby, "-I#{ROOT}/lib", "#{ROOT}/exe/carbuncle-resolver",
        "--config", config, "--log-level", "warn", in: File::NULL, out: w, err: stderr)
      w.close

      line = read_until(out, '"policy.lines_skipped"')
      assert line, "policy.lines_skipped was not logged at startup: #{File.read(stderr)[0, 300]}"
      event = JSON.parse(line)
      assert_equal "warn", event["level"]
      assert_equal "policy_loader", event["component"]
      assert_equal({"path" => blocklist, "non_ascii" => 1, "invalid" => 1}, event["payload"])

      Process.kill(:TERM, pid)
      status = wait_for_exit(pid, timeout: 10)
      assert status, "still running 10s after SIGTERM"
      pid = nil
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

  # Returns the first line containing needle; nil on EOF or after timeout.
  def read_until(io, needle, timeout: 20)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      left = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      return nil if left <= 0 || !io.wait_readable(left)
      line = io.gets or return nil
      return line if line.include?(needle)
    end
  end

  def wait_for_exit(pid, timeout:)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      _, status = Process.wait2(pid, Process::WNOHANG)
      return status if status
      return nil if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end
end
