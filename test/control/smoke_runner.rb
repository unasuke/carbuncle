# frozen_string_literal: true

# Phase 2 spec §2.4 / G3 — `bundle exec rake control:smoke`.
#
# Spawns a standalone ControlPlaneRactor on a throwaway Unix socket (no DNS
# listeners, no full Engine) and exercises all six JSON-RPC methods over the
# Bearer-token auth path, asserting each returns a `result` (not an `error`).
#
# policy_gate / cache / telemetry are nil: the dispatcher's handlers are
# nil-safe and still return their success payloads, so the smoke stays
# self-contained and fast. The dispatcher closes the connection after one
# request, so each method opens a fresh connection.
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
require "carbuncle"
require "socket"
require "json"
require "timeout"
require "securerandom"
require "fileutils"
require "tmpdir"

module ControlSmokeRunner
  CP = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor

  # A minimal but schema-valid Config.raw snapshot. Sending it back unchanged
  # via set_config yields an empty deep-diff (accepted, applied: []).
  CONFIG_SNAPSHOT = {
    engine: "ractor",
    logging: {level: "info"},
    control: {token: "******"}
  }.freeze

  # method => params (nil when the method takes none).
  CASES = [
    ["engine_info", nil],
    ["stats", nil],
    ["get_config", nil],
    ["reload_policy", nil],
    ["flush_cache", nil],
    ["set_config", {config: CONFIG_SNAPSHOT}]
  ].freeze

  module_function

  def run!
    socket_path = File.join(Dir.tmpdir, "carbuncle-control-smoke-#{SecureRandom.hex(4)}.sock")
    token = SecureRandom.hex(32)

    ractor = CP.spawn(
      socket_path: socket_path,
      policy_gate: nil,
      cache: nil,
      telemetry: nil,
      token: token,
      engine_info: nil,
      config_snapshot: CONFIG_SNAPSHOT
    )

    wait_for_socket(socket_path)

    failures = []
    begin
      CASES.each do |method, params|
        resp = call(socket_path, token, method, params)
        if resp.nil?
          failures << "[#{method}] no response"
        elsif resp["error"]
          failures << "[#{method}] error: #{resp["error"].inspect}"
        elsif !resp.key?("result")
          failures << "[#{method}] missing result: #{resp.inspect}"
        else
          puts "  ok #{method} -> #{resp["result"].inspect}"
        end
      end

      # Auth must actually be enforced: a missing/blank token => -32001.
      bad = call_raw(socket_path, "auth: Bearer deadbeef\n", "engine_info")
      if bad && bad["error"] && bad["error"]["code"] == -32001
        puts "  ok auth-reject -> -32001"
      else
        failures << "[auth] expected -32001 unauthorized for a bad token, got #{bad.inspect}"
      end
    ensure
      stop(ractor)
      FileUtils.rm_f(socket_path)
    end

    if failures.empty?
      puts "control:smoke: #{CASES.length} methods + auth-reject passed"
    else
      abort "control:smoke: #{failures.length} failures\n#{failures.join("\n")}"
    end
  end

  def call(socket_path, token, method, params)
    req = {jsonrpc: "2.0", method: method, id: 1}
    req[:params] = params if params
    call_raw(socket_path, "auth: Bearer #{token}\n", JSON.generate(req))
  end

  # Send the auth preamble then one request line; read one reply line.
  def call_raw(socket_path, auth_line, request_line)
    sock = UNIXSocket.new(socket_path)
    sock.write(auth_line)
    sock.write(request_line.end_with?("\n") ? request_line : "#{request_line}\n")
    ready, = IO.select([sock], nil, nil, 3)
    return nil unless ready
    line = sock.gets
    line && JSON.parse(line)
  rescue => e
    {"error" => {"message" => "#{e.class}: #{e.message}"}}
  ensure
    begin
      sock&.close
    rescue
      nil
    end
  end

  def wait_for_socket(path)
    200.times do
      return if File.socket?(path)
      sleep 0.01
    end
    abort "control:smoke: control socket #{path} never appeared"
  end

  def stop(ractor)
    ractor << :stop
    Timeout.timeout(2) { ractor.value }
  rescue
    nil
  end
end
