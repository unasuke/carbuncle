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

  # Phase 6 spec F-2: the snapshot is the running config with only
  # control.token masked. It used to replace the whole control section with
  # {token: "******"}, inventing a token and dropping the real keys, so a
  # get_config round trip always differed from the running config.
  def test_get_config_does_not_invent_a_control_section
    result = call("get_config")
    assert_equal "fiber", result["engine"]
    assert_nil result["control"], "this engine's config has no control section"
  end

  def test_get_config_sent_back_is_accepted_with_nothing_applied
    cfg = call("get_config")
    result = call("set_config", params: {config: cfg})
    assert_equal true, result["accepted"]
    assert_equal [], result["applied"]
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

  # Phase 6 spec F-3 (R-34): without control.token_file there is no token, so
  # no authentication; the socket's permissions guard it. Before, a token was
  # generated and kept only in memory, so nobody could use the control plane.
  def test_no_token_file_means_no_authentication
    socket = File.join(@tmp, "open.sock")
    engine, _port, thread = start_fiber_engine(stub: @stub, control_socket: socket)
    begin
      wait_until { File.exist?(socket) }
      conn = UNIXSocket.new(socket)
      conn.puts(JSON.generate({jsonrpc: "2.0", method: "engine_info", id: 1}))
      reply = JSON.parse(conn.gets)
      assert_nil reply["error"], "expected no auth; got #{reply.inspect}"
      assert_equal "fiber", reply["result"]["engine"]
    ensure
      conn&.close
      stop_fiber_engine(engine, thread)
    end
  end

  private

  # Phase 6 spec C-5 (R-36): connections that go quiet hold no slot past the
  # 2 s line deadline, and at most MAX_CONNECTIONS are served at once.
  def test_quiet_connections_are_capped_and_cut_off
    cap = F::ControlPlane::MAX_CONNECTIONS
    idle = Array.new(cap) do
      c = UNIXSocket.new(@socket_path)
      c.write("a") # one byte, no newline
      c
    end
    sleep 0.3
    extra = UNIXSocket.new(@socket_path)
    assert extra.wait_readable(2), "the connection over the cap is closed"
    assert_nil extra.read_nonblock(1, exception: false)
    # Once the quiet ones hit the line deadline the control plane answers again.
    result = nil
    wait_until(timeout: 6) do
      result = raw_call("engine_info")
      true
    rescue Errno::EPIPE, Errno::ECONNRESET, JSON::ParserError, TypeError
      false
    end
    assert_equal "fiber", result.dig("result", "engine")
  ensure
    (idle || []).each(&:close)
    extra&.close
  end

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
