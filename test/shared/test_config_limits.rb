# frozen_string_literal: true

require "test_helper"

# Phase 6 spec F-2 (R-41): limits used to reach the engines unchecked, so a 0
# or a string surfaced far from the config (a zero timeout, a crash in an
# engine). Config.build now rejects them with a ValidationError naming the key.
class TestConfigLimits < Minitest::Test
  C = Carbuncle::Resolver::Shared::Config
  S = Carbuncle::Resolver::Shared

  def build(limits) = C.build({listen: {udp: ["127.0.0.1:5353"]}, limits: limits})

  def error_paths(limits)
    err = assert_raises(C::ValidationError) { build(limits) }
    err.errors.map { |e| e[:path] }
  end

  def test_valid_overrides_are_applied
    limits = build(upstream_timeout_ms: 500, nsec3_max_iterations: 0, target_fetch_policy: [1, 1, 0, 0, 0]).limits
    assert_equal 500, limits.upstream_timeout_ms
    assert_equal 0, limits.nsec3_max_iterations
    assert_equal [1, 1, 0, 0, 0], limits.target_fetch_policy
  end

  def test_most_keys_must_be_a_positive_integer
    assert_equal ["limits.upstream_timeout_ms"], error_paths(upstream_timeout_ms: 0)
    assert_equal ["limits.tcp_max_connections"], error_paths(tcp_max_connections: -1)
    assert_equal ["limits.per_client_qps"], error_paths(per_client_qps: "20")
    assert_equal ["limits.per_ns_inflight"], error_paths(per_ns_inflight: 1.5)
  end

  def test_keys_added_in_phase_6_follow_the_default_rule
    assert_equal ["limits.tcp_listener_read_timeout_ms"], error_paths(tcp_listener_read_timeout_ms: 0)
  end

  def test_response_sizes_are_between_512_and_65535
    assert_equal ["limits.max_response_bytes_edns"], error_paths(max_response_bytes_edns: 511)
    assert_equal ["limits.max_response_bytes_no_edns"], error_paths(max_response_bytes_no_edns: 65_536)
    assert_equal 1232, build(max_response_bytes_edns: 1232).limits.max_response_bytes_edns
  end

  def test_rsa_bits_are_between_1024_and_16384
    assert_equal ["limits.dnssec_max_rsa_bits"], error_paths(dnssec_max_rsa_bits: 512)
    assert_equal ["limits.dnssec_max_rsa_bits"], error_paths(dnssec_max_rsa_bits: 32_768)
  end

  def test_nsec3_iterations_may_be_zero_but_not_negative
    assert_equal ["limits.nsec3_max_iterations"], error_paths(nsec3_max_iterations: -1)
  end

  def test_target_fetch_policy_is_five_non_negative_integers
    assert_equal ["limits.target_fetch_policy"], error_paths(target_fetch_policy: [3, 2, 1])
    assert_equal ["limits.target_fetch_policy"], error_paths(target_fetch_policy: [3, 2, 1, 0, -1])
    assert_equal ["limits.target_fetch_policy"], error_paths(target_fetch_policy: "3 2 1 0 0")
  end

  def test_an_unknown_key_is_an_error
    assert_equal ["limits.upstream_timout_ms"], error_paths(upstream_timout_ms: 500)
  end

  def test_every_error_is_reported_at_once
    assert_equal %w[limits.max_depth limits.max_cname_chain].sort, error_paths(max_depth: 0, max_cname_chain: 0).sort
  end

  def test_the_defaults_pass_their_own_rules
    S::LIMITS_V0.to_h.each do |key, value|
      assert_nil C.limit_error(key, value), "default #{key}=#{value.inspect}"
    end
  end
end
