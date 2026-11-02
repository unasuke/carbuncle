# frozen_string_literal: true

require "test_helper"
require "socket"
require "json"
require "tmpdir"
require "fileutils"
require "timeout"
require_relative "../engines/ractor/support/ractor_runner"

# set_config only checks (Phase 6 spec F-2 / ADR-074):
#
#   - a payload identical to the running config is accepted, applied: []
#   - any top-level difference returns -32002 restart_required with the keys
#   - a payload that does not build into a Config returns -32003
#   - get_config returns a snapshot with control.token masked, and sending it
#     back shows no difference
#
# Before, policy / logging / telemetry changes were "accepted" although only
# a policy reload ever happened, and the new values were never applied.
#
# Token auth is disabled in this suite (token: nil) so the cases focus on
# set_config / get_config logic.
class TestControlPlaneSetConfig < Minitest::Test
  CP = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor

  INITIAL_CONFIG = {
    engine: "ractor",
    listen: {udp: ["127.0.0.1:5353"]},
    cache: {max_entries: 100_000},
    policy: {block_mode: "nxdomain"},
    logging: {level: "info"},
    telemetry: {retention_days: 30},
    control: {token: "secret-do-not-leak"}
  }.freeze

  def setup
    @runner = RactorRunner.new
    @tmp = Dir.mktmpdir("control_plane_set_config")
    @socket_path = File.join(@tmp, "control.sock")
    @ractor = @runner.register(:control_plane, CP.spawn(
      socket_path: @socket_path,
      policy_gate: nil,
      cache: nil,
      telemetry: nil,
      token: nil,
      config_snapshot: INITIAL_CONFIG
    ))
    wait_until { File.exist?(@socket_path) }
  end

  def teardown
    @runner.teardown
    FileUtils.rm_rf(@tmp)
  end

  def test_get_config_masks_control_token
    reply = call("get_config")
    cfg = reply["result"]
    assert_equal "******", cfg["control"]["token"], "control.token must be masked"
    assert_equal "info", cfg["logging"]["level"]
  end

  def test_set_config_with_no_change_is_accepted_and_applies_nothing
    reply = call("set_config", {config: deep_stringify(INITIAL_CONFIG)})
    assert_nil reply["error"], "expected accept; got #{reply.inspect}"
    assert_equal true, reply["result"]["accepted"]
    assert_equal [], reply["result"]["applied"]
  end

  def test_get_config_sent_back_shows_no_difference
    cfg = call("get_config")["result"]
    reply = call("set_config", {config: cfg})
    assert_nil reply["error"], "the masked token must not count as a change; got #{reply.inspect}"
    assert_equal [], reply["result"]["applied"]
  end

  def test_set_config_policy_change_requires_a_restart
    new_cfg = INITIAL_CONFIG.merge(policy: {block_mode: "refused"})
    reply = call("set_config", {config: deep_stringify(new_cfg)})
    assert_equal(-32002, reply["error"]["code"])
    assert_equal ["policy"], reply["error"]["data"]["fields"]
  end

  def test_set_config_logging_change_requires_a_restart
    new_cfg = INITIAL_CONFIG.merge(logging: {level: "debug"})
    reply = call("set_config", {config: deep_stringify(new_cfg)})
    assert_equal(-32002, reply["error"]["code"])
    assert_equal ["logging"], reply["error"]["data"]["fields"]
  end

  def test_set_config_rejects_a_missing_blocklist_file
    new_cfg = INITIAL_CONFIG.merge(policy: {block_mode: "nxdomain", blocklists: [{type: "hosts", path: File.join(@tmp, "nope.txt")}]})
    reply = call("set_config", {config: deep_stringify(new_cfg)})
    assert_equal(-32003, reply["error"]["code"])
    refute_empty reply["error"]["data"]["errors"]
  end

  def test_set_config_rejects_a_bad_limit
    new_cfg = INITIAL_CONFIG.merge(limits: {upstream_timeout_ms: 0})
    reply = call("set_config", {config: deep_stringify(new_cfg)})
    assert_equal(-32003, reply["error"]["code"])
    paths = reply["error"]["data"]["errors"].map { |e| e["path"] }
    assert_includes paths, "limits.upstream_timeout_ms"
  end

  def test_set_config_rejects_engine_change_with_restart_required
    new_cfg = INITIAL_CONFIG.merge(engine: "ractor")  # same value
    new_cfg = new_cfg.merge(listen: {udp: ["127.0.0.1:5354"]})  # listen is NOT hot-reloadable
    reply = call("set_config", {config: deep_stringify(new_cfg)})
    assert_equal(-32002, reply["error"]["code"])
    assert_equal "restart_required", reply["error"]["message"]
    assert_includes reply["error"]["data"]["fields"], "listen"
  end

  def test_set_config_rejects_invalid_payload_with_validation_failed
    bad_cfg = {engine: "not-a-real-engine"}  # SCHEMA expects in %w[ractor]
    reply = call("set_config", {config: deep_stringify(bad_cfg)})
    assert_equal(-32003, reply["error"]["code"])
    assert_equal "validation_failed", reply["error"]["message"]
  end

  # Security review of the F-2 commit: set_config builds the config, which
  # opens the files the payload names as the resolver's user. What comes back
  # must not quote their contents, and a FIFO or device must not hang it.
  def test_a_file_s_contents_are_not_echoed
    secret = File.join(@tmp, "secret.txt")
    File.write(secret, "example. IN hunter2-not-for-you x\n")
    new_cfg = INITIAL_CONFIG.merge(dnssec: {trust_anchor: secret})
    reply = call("set_config", {config: deep_stringify(new_cfg)})
    assert_equal(-32003, reply["error"]["code"])
    refute_includes JSON.generate(reply), "hunter2", "the file's contents leaked into the reply"
  end

  def test_a_fifo_as_a_blocklist_does_not_hang
    fifo = File.join(@tmp, "list.fifo")
    File.mkfifo(fifo)
    new_cfg = INITIAL_CONFIG.merge(policy: {block_mode: "nxdomain", blocklists: [{type: "plain", path: fifo}]})
    reply = Timeout.timeout(5) { call("set_config", {config: deep_stringify(new_cfg)}) }
    assert_equal(-32003, reply["error"]["code"])
  end

  def test_an_unexpected_error_returns_only_its_class
    fifo = File.join(@tmp, "allow.fifo")
    File.mkfifo(fifo)
    new_cfg = INITIAL_CONFIG.merge(policy: {block_mode: "nxdomain", allowlist_file: fifo})
    reply = Timeout.timeout(5) { call("set_config", {config: deep_stringify(new_cfg)}) }
    assert_equal(-32003, reply["error"]["code"])
    assert_equal [{"path" => "", "message" => "ArgumentError"}], reply["error"]["data"]["errors"]
  end

  def test_engine_info_includes_contract_version
    reply = call("engine_info")
    assert_equal 1, reply["result"]["contract_version"]
    assert_equal "ractor", reply["result"]["engine"]
    assert reply["result"]["uptime_sec"] >= 0
  end

  private

  def call(method, params = nil)
    s = UNIXSocket.new(@socket_path)
    req = {jsonrpc: "2.0", method: method, id: 1}
    req[:params] = params if params
    s.puts(JSON.generate(req))
    line = s.gets
    raise "no response from control plane" if line.nil?
    JSON.parse(line)
  ensure
    s&.close
  end

  def deep_stringify(obj)
    case obj
    when Hash then obj.each_with_object({}) { |(k, v), h| h[k.to_s] = deep_stringify(v) }
    when Array then obj.map { |v| deep_stringify(v) }
    else obj
    end
  end

  def wait_until(timeout: 3)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "wait_until timed out" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end
end
