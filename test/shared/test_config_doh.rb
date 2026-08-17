# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"

# Phase 5 DoH spec §7.3 — listen.doh / doh_path / engine fail-fast.
class TestConfigDoh < Minitest::Test
  C = Carbuncle::Resolver::Shared::Config

  def fiber_config(listen, engine: "fiber")
    C.build({engine: engine, listen: listen})
  end

  def with_tls
    fix = TlsFixtures.self_signed
    TlsFixtures.with_cert_files(fix) { |cert, key| yield({cert_path: cert, key_path: key}) }
  end

  # --- listen spec ------------------------------------------------------

  def test_doh_listener_spec_carries_tls_and_path
    with_tls do |tls|
      config = fiber_config({doh: ["127.0.0.1:8443"], tls: tls})
      doh = config.listen_specs.find { |s| s[:transport] == :doh }
      refute_nil doh
      assert_equal 8443, doh[:port]
      assert_equal tls[:cert_path], doh[:tls][:cert_path]
      assert_equal "/dns-query", doh[:path]
      assert_equal "/dns-query", config.doh_path
    end
  end

  def test_multiple_doh_entries_each_become_a_listener
    with_tls do |tls|
      config = fiber_config({doh: ["127.0.0.1:8443", "127.0.0.1:8444"], tls: tls})
      ports = config.listen_specs.select { |s| s[:transport] == :doh }.map { |s| s[:port] }
      assert_equal [8443, 8444], ports.sort
    end
  end

  def test_empty_doh_array_is_the_same_as_unset
    config = fiber_config({doh: [], udp: ["127.0.0.1:5353"]})
    assert(config.listen_specs.none? { |s| s[:transport] == :doh })
  end

  def test_doh_without_tls_rejected
    err = assert_raises(C::ValidationError) { fiber_config({doh: ["127.0.0.1:8443"]}) }
    assert_match(/listen\.tls\.cert_path/, err.message)
    assert_match(/listen\.doh/, err.message, "the message must mention doh, not just dot")
  end

  def test_dot_only_message_still_mentions_both
    err = assert_raises(C::ValidationError) { C.build({listen: {dot: ["0.0.0.0:853"]}}) }
    assert_match(/required when listen\.dot or listen\.doh is set/, err.message)
  end

  # --- engine fail-fast (ADR-056) ---------------------------------------

  def test_doh_with_ractor_engine_is_rejected
    with_tls do |tls|
      err = assert_raises(C::ValidationError) do
        C.build({engine: "ractor", listen: {doh: ["127.0.0.1:8443"], tls: tls}})
      end
      assert_match(/listen\.doh requires engine: fiber/, err.message)
    end
  end

  def test_doh_with_default_engine_is_rejected
    # The default engine is "ractor", so omitting the key must fail too rather
    # than silently binding nothing.
    with_tls do |tls|
      err = assert_raises(C::ValidationError) do
        C.build({listen: {doh: ["127.0.0.1:8443"], tls: tls}})
      end
      assert_match(/listen\.doh requires engine: fiber/, err.message)
    end
  end

  def test_dot_is_unaffected_by_the_engine_check
    with_tls do |tls|
      config = C.build({engine: "ractor", listen: {dot: ["127.0.0.1:8853"], tls: tls}})
      assert(config.listen_specs.any? { |s| s[:transport] == :dot })
    end
  end

  # --- doh_path ---------------------------------------------------------

  def test_doh_path_override
    with_tls do |tls|
      config = fiber_config({doh: ["127.0.0.1:8443"], doh_path: "/q", tls: tls})
      assert_equal "/q", config.doh_path
      assert_equal "/q", config.listen_specs.find { |s| s[:transport] == :doh }[:path]
    end
  end

  def test_doh_path_rejects_malformed_values
    {
      "/" => /2-128/,
      "" => /2-128/,
      "dns-query" => /must start with/,
      "/dns query" => /printable ASCII/,
      "/dnsé" => /printable ASCII/,
      "/a?b" => /must not contain/,
      "/a#b" => /must not contain/,
      "//dns-query" => /must not contain/,
      "/#{"a" * 128}" => /2-128/
    }.each do |value, pattern|
      err = assert_raises(C::ValidationError, "expected #{value.inspect} to be rejected") do
        C.build({engine: "fiber", listen: {doh_path: value}})
      end
      assert_match(pattern, err.message, value.inspect)
    end
  end

  def test_doh_path_accepts_the_boundaries
    assert_equal "/q", C.build({engine: "fiber", listen: {doh_path: "/q"}}).doh_path
    longest = "/" + ("a" * 127)
    assert_equal longest, C.build({engine: "fiber", listen: {doh_path: longest}}).doh_path
  end

  # --- bind address is not restricted by Config (§3) ---------------------

  def test_wildcard_bind_is_accepted
    # Restricting exposure is a documented operational rule, not something the
    # config layer polices — a denylist of "public" addresses is unmaintainable.
    with_tls do |tls|
      config = fiber_config({doh: ["0.0.0.0:8443"], tls: tls})
      assert_equal "0.0.0.0", config.listen_specs.find { |s| s[:transport] == :doh }[:host]
    end
  end

  # --- limits -----------------------------------------------------------

  def test_doh_limits_defaults
    limits = C.build({}).limits
    assert_equal 65535, limits.doh_max_body_bytes
    assert_equal 256, limits.doh_max_connections
    assert_equal 30000, limits.doh_idle_timeout_ms
  end

  def test_doh_limits_overridable
    limits = C.build({limits: {doh_max_connections: 8, doh_max_body_bytes: 4096}}).limits
    assert_equal 8, limits.doh_max_connections
    assert_equal 4096, limits.doh_max_body_bytes
    assert_equal 30000, limits.doh_idle_timeout_ms
  end
end
