# frozen_string_literal: true

require "test_helper"
require "yaml"
require "json"
require_relative "../engines/ractor/support/ractor_runner"

# Phase 2 spec §6.4 / §8.3 — verify that `control/openapi.yaml` and the
# ControlPlaneRactor implementation agree on:
#
#   - contract_version (yaml vs Contract::VERSION)
#   - the set of supported method names
#   - each successful response carrying the `required` keys declared in the
#     schema
#   - the three contract-specific error codes (-32001/-32002/-32003) and
#     their `message` strings
#
# The implementation is exercised through ControlPlaneRactor.handle_method
# directly (no UDS in the loop) — that path is the same code the Ractor
# block dispatches to, and avoids the timing flakiness of UNIX socket I/O.
# stats needs a live TelemetryRactor to dump from, so we spawn one with
# RactorRunner.
class TestOpenapiContract < Minitest::Test
  CP = Carbuncle::Resolver::Engines::Ractor::ControlPlaneRactor
  TR = Carbuncle::Resolver::Engines::Ractor::TelemetryRactor

  YAML_PATH = File.expand_path("../../control/openapi.yaml", __dir__)
  SPEC = YAML.load_file(YAML_PATH)

  EXPECTED_METHODS = %w[reload_policy flush_cache stats get_config set_config engine_info].freeze
  EXPECTED_ERROR_CODES = [-32001, -32002, -32003].freeze

  def setup
    @runner = RactorRunner.new
  end

  def teardown
    @runner.teardown
  end

  def test_contract_version_matches_constant
    assert_equal Carbuncle::Resolver::Shared::Contract::VERSION, SPEC["contract_version"],
      "openapi.yaml contract_version must match Shared::Contract::VERSION"
  end

  def test_yaml_advertises_exactly_the_implemented_methods
    yaml_methods = SPEC["methods"].keys.sort
    assert_equal EXPECTED_METHODS.sort, yaml_methods,
      "openapi.yaml methods drift detected — keep in sync with handle_method"
  end

  def test_yaml_advertises_exactly_the_implemented_error_codes
    yaml_codes = SPEC["errors"].keys.sort
    assert_equal EXPECTED_ERROR_CODES.sort, yaml_codes,
      "openapi.yaml errors drift — keep in sync with ControlPlaneRactor"
  end

  def test_engine_info_response_includes_all_required_keys
    res = call_wire("engine_info")
    required = SPEC["methods"]["engine_info"]["result"]["required"]
    required.each do |key|
      assert res.key?(key), "engine_info result missing #{key.inspect}; got #{res.keys.inspect}"
    end
    assert_equal SPEC["contract_version"], res["contract_version"]
  end

  def test_reload_policy_and_flush_cache_return_accepted_true
    %w[reload_policy flush_cache].each do |m|
      res = call_wire(m)
      required = SPEC["methods"][m]["result"]["required"]
      required.each do |key|
        assert res.key?(key), "#{m} result missing #{key.inspect}"
      end
      assert_equal true, res["accepted"]
    end
  end

  def test_get_config_returns_object_with_masked_token
    snapshot = {control: {token: "secret-xxx"}, policy: {block_mode: "nxdomain"}}.freeze
    res = call_wire("get_config", snapshot: snapshot)
    refute_nil res, "get_config must return an object"
    assert_equal "******", res["control"]["token"]
  end

  def test_set_config_response_shape
    # Only an unchanged config is accepted (Phase 6 spec F-2 / ADR-074).
    snapshot = {policy: {block_mode: "nxdomain"}}.freeze
    new_cfg = {"policy" => {"block_mode" => "nxdomain"}}
    res = call_wire("set_config", params: {"config" => new_cfg}, snapshot: snapshot)
    required = SPEC["methods"]["set_config"]["result"]["required"]
    required.each do |key|
      assert res.key?(key), "set_config result missing #{key.inspect}"
    end
    assert_kind_of Array, res["applied"]
    assert(res["applied"].all? { |x| x.is_a?(String) }, "applied entries must be strings")
  end

  def test_stats_returns_required_keys
    tel = @runner.register(:tel, TR.spawn(level: :error))
    res = call_wire("stats", telemetry: tel)
    refute_nil res
    required = SPEC["methods"]["stats"]["result"]["required"]
    required.each do |key|
      assert res.key?(key), "stats result missing #{key.inspect}"
    end
  end

  def test_unknown_method_returns_method_not_found
    reply = wire_reply("does_not_exist")
    assert_equal(-32601, reply["error"]["code"])
  end

  def test_restart_required_error_shape_matches_spec
    snapshot = {policy: {block_mode: "nxdomain"}, listen: {udp: ["127.0.0.1:5353"]}}.freeze
    new_cfg = {"policy" => {"block_mode" => "nxdomain"}, "listen" => {"udp" => ["127.0.0.1:5354"]}}
    reply = wire_reply("set_config", params: {"config" => new_cfg}, snapshot: snapshot)
    err = reply["error"]
    assert_equal(-32002, err["code"])
    assert_equal SPEC["errors"][-32002]["name"], err["message"]
    assert_kind_of Array, err["data"]["fields"]
  end

  def test_validation_failed_error_shape_matches_spec
    new_cfg = {"engine" => "not-a-real-engine"}
    reply = wire_reply("set_config", params: {"config" => new_cfg})
    err = reply["error"]
    assert_equal(-32003, err["code"])
    assert_equal SPEC["errors"][-32003]["name"], err["message"]
    assert_kind_of Array, err["data"]["errors"]
  end

  def test_unauthorized_token_check_matches_spec_name
    # Exercise token_ok? directly — the wire-level path is covered by
    # test_token_auth.rb; here we just verify the helper returns false for
    # the documented failure modes so the -32001 spec entry stays accurate.
    token = "a" * 64
    refute CP.token_ok?(nil, token)
    refute CP.token_ok?("", token)
    refute CP.token_ok?("auth: Bearer wrong", token)
    refute CP.token_ok?("no-auth-keyword", token)
    assert CP.token_ok?("auth: Bearer #{token}", token)
    assert CP.token_ok?("AUTH: Bearer #{token}", token), "header name case-insensitive per spec"
  end

  private

  # Round-trip the reply through JSON.generate / JSON.parse so the test
  # observes the exact same wire-encoded shape that a UDS client sees.
  # ControlPlaneRactor's handle_method builds Hashes with symbol keys, but
  # JSON serialization stringifies them — that is what the contract is
  # actually expressed in.
  def wire_reply(method, params: nil, telemetry: nil, snapshot: {})
    req = {"method" => method, "id" => 1}
    req["params"] = params if params
    raw_reply = CP.handle_method(req, nil, nil, telemetry, default_engine_info, snapshot)
    JSON.parse(JSON.generate(raw_reply))
  end

  def call_wire(method, params: nil, telemetry: nil, snapshot: {})
    reply = wire_reply(method, params: params, telemetry: telemetry, snapshot: snapshot)
    raise "method #{method} returned error: #{reply.inspect}" if reply["error"]
    reply["result"]
  end

  def default_engine_info
    {
      engine: "ractor",
      version: Carbuncle::VERSION,
      contract_version: Carbuncle::Resolver::Shared::Contract::VERSION,
      started_at_epoch_ms: (Time.now.to_f * 1000).to_i
    }
  end
end
