# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "json"
require "tmpdir"
require "fileutils"
require_relative "support/fiber_helper"

# Phase 3 spec §6.10 / §7 — FiberEngine Control Plane over UDS: all 6 JSON-RPC
# methods plus token auth, exercised through the real socket path.
class TestFiberControlPlane < Minitest::Test
  include FiberHelper

  def setup
    @stub = build_example_stub
    @stub.start
    @tmp = Dir.mktmpdir("fiber_control_plane")
    @socket_path = File.join(@tmp, "control.sock")
    @token_path = File.join(@tmp, "control.token")
    @engine, @port, @thread = start_fiber_engine(
      stub: @stub, control_socket: @socket_path, control_token_file: @token_path
    )
    wait_until { File.exist?(@socket_path) && File.exist?(@token_path) }
    @token = File.read(@token_path).strip
  end

  def teardown
    stop_fiber_engine(@engine, @thread)
    @stub.stop
    FileUtils.rm_rf(@tmp)
  end

  def test_token_written_with_mode_0640
    assert_equal 64, @token.length
    mode = File.stat(@token_path).mode & 0o777
    assert_equal 0o640, mode
  end

  def test_engine_info
    result = call("engine_info")
    assert_equal "fiber", result["engine"]
    assert_equal Carbuncle::Resolver::Shared::Contract::VERSION, result["contract_version"]
    assert_equal Carbuncle::VERSION, result["version"]
    assert_operator result["uptime_sec"], :>=, 0.0
  end

  def test_stats
    ask(@port, "host.example.com.", W::TYPE[:A])
    result = call("stats")
    assert_equal "fiber", result["engine"]
    assert_operator result["queries_received"], :>=, 1
  end

  def test_reload_policy_and_flush_cache_ack
    assert_equal true, call("reload_policy")["accepted"]
    assert_equal true, call("flush_cache")["accepted"]
  end

  def test_get_config_masks_token
    result = call("get_config")
    assert_equal "******", result["control"]["token"]
  end

  def test_unknown_method
    reply = raw_call("bogus_method")
    assert_equal(-32601, reply["error"]["code"])
  end

  def test_missing_token_rejected
    reply = raw_call_no_auth("stats")
    assert_equal(-32001, reply["error"]["code"])
  end

  def test_bad_token_rejected
    reply = raw_call("stats", token: "deadbeef")
    assert_equal(-32001, reply["error"]["code"])
  end

  private

  def call(method, params: nil)
    reply = raw_call(method, params: params)
    raise "method #{method} errored: #{reply.inspect}" if reply["error"]
    reply["result"]
  end

  def raw_call(method, params: nil, token: @token)
    conn = UNIXSocket.new(@socket_path)
    conn.puts("auth: Bearer #{token}")
    req = {jsonrpc: "2.0", method: method, id: 1}
    req[:params] = params if params
    conn.puts(JSON.generate(req))
    JSON.parse(conn.gets)
  ensure
    conn&.close
  end

  def raw_call_no_auth(method)
    conn = UNIXSocket.new(@socket_path)
    conn.puts(JSON.generate({jsonrpc: "2.0", method: method, id: 1}))
    JSON.parse(conn.gets)
  ensure
    conn&.close
  end
end
