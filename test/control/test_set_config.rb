# frozen_string_literal: true

require "test_helper"
require "socket"
require "json"
require "tmpdir"
require "fileutils"
require_relative "../engines/ractor/support/ractor_runner"

# Phase 2 spec §6.3 / Q3 / Q5 — set_config hot-reload decisions.
#
#   - changes to `policy.*` / `logging.*` / `telemetry.*` are accepted
#   - everything else returns -32002 restart_required
#   - schema-invalid payloads return -32003 validation_failed
#   - get_config returns a snapshot with control.token masked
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

  def test_set_config_accepts_policy_only_change
    new_cfg = INITIAL_CONFIG.merge(policy: {block_mode: "refused"})
    reply = call("set_config", {config: deep_stringify(new_cfg)})
    assert_nil reply["error"], "expected accept; got #{reply.inspect}"
    assert_equal true, reply["result"]["accepted"]
    assert_includes reply["result"]["applied"], "policy"
  end

  def test_set_config_accepts_logging_only_change
    new_cfg = INITIAL_CONFIG.merge(logging: {level: "debug"})
    reply = call("set_config", {config: deep_stringify(new_cfg)})
    assert_nil reply["error"]
    assert_includes reply["result"]["applied"], "logging"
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
