# frozen_string_literal: true

require "test_helper"
require "socket"
require "json"
require "tmpdir"
require "fileutils"
require "securerandom"
require_relative "../engines/ractor/support/ractor_runner"

# Phase 2 spec §6.3 / Q4 / ADR-025 — auth: Bearer <token> validation.
#
# Three cases: token missing, token mismatch, token match. The Ractor
# is spawned standalone (without an Engine) and talked to via UDS.
class TestControlPlaneTokenAuth < Minitest::Test
  CP = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor

  def setup
    @runner = RactorRunner.new
    @tmp = Dir.mktmpdir("control_plane_token_auth")
    @socket_path = File.join(@tmp, "control.sock")
    @token = SecureRandom.hex(32)
    @ractor = @runner.register(:control_plane, CP.spawn(
      socket_path: @socket_path,
      policy_gate: nil,
      cache: nil,
      telemetry: nil,
      token: @token
    ))
    wait_until { File.exist?(@socket_path) }
  end

  def teardown
    @runner.teardown
    FileUtils.rm_rf(@tmp)
  end

  def test_missing_auth_returns_unauthorized
    reply = exchange(send_auth: nil, send_request: false)
    assert_equal(-32001, reply["error"]["code"])
    assert_equal "unauthorized", reply["error"]["message"]
  end

  def test_mismatched_auth_returns_unauthorized
    reply = exchange(send_auth: "auth: Bearer #{SecureRandom.hex(32)}", send_request: false)
    assert_equal(-32001, reply["error"]["code"])
  end

  def test_matching_auth_allows_method_call
    reply = exchange(send_auth: "auth: Bearer #{@token}", send_request: true)
    assert_nil reply["error"], "expected success, got: #{reply.inspect}"
    assert_equal "0.1.0", reply["result"]["version"]
    assert_equal 1, reply["result"]["contract_version"]
  end

  def test_token_check_is_case_insensitive_on_header_name
    reply = exchange(send_auth: "AUTH: Bearer #{@token}", send_request: true)
    assert_nil reply["error"], "header name should be case-insensitive"
    assert_equal "ractor", reply["result"]["engine"]
  end

  private

  def exchange(send_auth:, send_request:)
    s = UNIXSocket.new(@socket_path)
    s.puts(send_auth) if send_auth
    if send_request
      s.puts(JSON.generate({jsonrpc: "2.0", method: "engine_info", id: 1}))
    end
    line = s.gets
    raise "no response from control plane" if line.nil?
    JSON.parse(line)
  ensure
    s&.close
  end

  def wait_until(timeout: 3)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "wait_until timed out" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end
end
