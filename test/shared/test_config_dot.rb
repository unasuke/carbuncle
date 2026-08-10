# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"

# Phase 5 DoT (ADR-044/047). Config validation for forwarding (upstream.*) and
# the inbound DoT listener (listen.dot + listen.tls).
class TestConfigDot < Minitest::Test
  C = Carbuncle::Resolver::Shared::Config

  # --- upstream / forwarding ---------------------------------------------

  def test_default_upstream_is_iterative
    config = C.build({})
    assert_equal :iterative, config.upstream.mode
    refute config.upstream.forwarding?
    assert_empty config.upstream.forwarders
  end

  def test_forwarding_mode_with_forwarders
    config = C.build({upstream: {mode: "forwarding", forwarders: [
      {address: "1.1.1.1", auth_name: "cloudflare-dns.com"}
    ]}})
    assert config.upstream.forwarding?
    f = config.upstream.forwarders.first
    assert_equal "1.1.1.1", f.address
    assert_equal 853, f.port, "port defaults to 853"
    assert_equal :strict, f.profile, "profile defaults to strict"
    assert_equal "cloudflare-dns.com", f.auth_name
  end

  def test_forwarding_requires_non_empty_forwarders
    err = assert_raises(C::ValidationError) { C.build({upstream: {mode: "forwarding"}}) }
    assert_match(/forwarders/, err.message)
    assert_raises(C::ValidationError) { C.build({upstream: {mode: "forwarding", forwarders: []}}) }
  end

  def test_invalid_mode_rejected
    assert_raises(C::ValidationError) { C.build({upstream: {mode: "bogus"}}) }
  end

  def test_forwarder_address_must_be_ip
    err = assert_raises(C::ValidationError) do
      C.build({upstream: {mode: "forwarding", forwarders: [{address: "dns.example.com", auth_name: "x"}]}})
    end
    assert_match(/IP literal/, err.message)
  end

  def test_strict_requires_auth_name_or_pins
    err = assert_raises(C::ValidationError) do
      C.build({upstream: {mode: "forwarding", forwarders: [{address: "9.9.9.9"}]}})
    end
    assert_match(/auth_name or spki_pins/, err.message)
  end

  def test_strict_with_pins_only_ok
    config = C.build({upstream: {mode: "forwarding", forwarders: [
      {address: "9.9.9.9", spki_pins: ["abc123=="]}
    ]}})
    f = config.upstream.forwarders.first
    assert_nil f.auth_name
    assert_equal ["abc123=="], f.spki_pins
  end

  def test_opportunistic_no_auth_required
    config = C.build({upstream: {mode: "forwarding", forwarders: [
      {address: "9.9.9.9", profile: "opportunistic"}
    ]}})
    assert_equal :opportunistic, config.upstream.forwarders.first.profile
  end

  def test_invalid_profile_rejected
    assert_raises(C::ValidationError) do
      C.build({upstream: {mode: "forwarding", forwarders: [{address: "9.9.9.9", profile: "loose", auth_name: "x"}]}})
    end
  end

  def test_ca_file_must_exist
    err = assert_raises(C::ValidationError) do
      C.build({upstream: {mode: "forwarding", forwarders: [
        {address: "9.9.9.9", auth_name: "x", ca_file: "/no/such/ca.pem"}
      ]}})
    end
    assert_match(/ca_file/, err.message)
  end

  def test_forwarder_data_is_shareable
    config = C.build({upstream: {mode: "forwarding", forwarders: [{address: "1.1.1.1", auth_name: "x"}]}})
    assert Ractor.shareable?(config.upstream), "Upstream/Forwarder must be Ractor-shareable"
  end

  # --- listen.dot / listen.tls -------------------------------------------

  def test_dot_listener_spec_with_tls
    fix = TlsFixtures.self_signed
    TlsFixtures.with_cert_files(fix) do |cert, key|
      config = C.build({listen: {dot: ["0.0.0.0:853"], tls: {cert_path: cert, key_path: key}}})
      dot = config.listen_specs.find { |s| s[:transport] == :dot }
      refute_nil dot
      assert_equal 853, dot[:port]
      assert_equal cert, dot[:tls][:cert_path]
      assert_equal key, dot[:tls][:key_path]
    end
  end

  def test_dot_chain_path_is_optional_and_defaults_to_nil
    fix = TlsFixtures.self_signed
    TlsFixtures.with_cert_files(fix) do |cert, key|
      config = C.build({listen: {dot: ["0.0.0.0:853"], tls: {cert_path: cert, key_path: key}}})
      dot = config.listen_specs.find { |s| s[:transport] == :dot }
      assert_nil dot[:tls][:chain_path], "intermediates then come from cert_path"
    end
  end

  def test_dot_chain_path_is_carried_onto_the_spec
    fix = TlsFixtures.self_signed
    TlsFixtures.with_cert_files(fix) do |cert, key|
      config = C.build({listen: {dot: ["0.0.0.0:853"],
                                 tls: {cert_path: cert, key_path: key, chain_path: cert}}})
      dot = config.listen_specs.find { |s| s[:transport] == :dot }
      assert_equal cert, dot[:tls][:chain_path]
    end
  end

  def test_dot_with_missing_chain_file_rejected
    fix = TlsFixtures.self_signed
    TlsFixtures.with_cert_files(fix) do |cert, key|
      err = assert_raises(C::ValidationError) do
        C.build({listen: {dot: ["0.0.0.0:853"],
                          tls: {cert_path: cert, key_path: key, chain_path: "/no/chain.pem"}}})
      end
      assert_match(/listen\.tls\.chain_path/, err.message)
    end
  end

  def test_dot_without_tls_rejected
    err = assert_raises(C::ValidationError) { C.build({listen: {dot: ["0.0.0.0:853"]}}) }
    assert_match(/listen\.tls\.cert_path/, err.message)
  end

  def test_dot_with_missing_cert_file_rejected
    err = assert_raises(C::ValidationError) do
      C.build({listen: {dot: ["0.0.0.0:853"], tls: {cert_path: "/no/cert.pem", key_path: "/no/key.pem"}}})
    end
    assert_match(/file not found/, err.message)
  end

  def test_no_dot_no_tls_required
    config = C.build({listen: {udp: ["127.0.0.1:53"]}})
    assert(config.listen_specs.none? { |s| s[:transport] == :dot })
  end

  # --- new limits --------------------------------------------------------

  def test_dot_limits_defaults
    config = C.build({})
    assert_equal 3000, config.limits.dot_handshake_timeout_ms
    assert_equal 15000, config.limits.dot_idle_timeout_ms
    assert_equal 2, config.limits.dot_max_conns_per_upstream
    assert_equal 3000, config.limits.dot_listener_handshake_timeout_ms
    assert_equal 64, config.limits.dot_max_concurrent_handshakes
    assert_equal 512, config.limits.dot_max_connections
  end

  def test_dot_limits_overridable
    config = C.build({limits: {dot_handshake_timeout_ms: 5000, dot_max_conns_per_upstream: 8}})
    assert_equal 5000, config.limits.dot_handshake_timeout_ms
    assert_equal 8, config.limits.dot_max_conns_per_upstream
  end
end
