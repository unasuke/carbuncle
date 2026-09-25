# frozen_string_literal: true

require "test_helper"

# ADoT spec §4.4 / §4.5 — upstream.adot, its fail-fast checks and the limits.
class TestConfigAdot < Minitest::Test
  C = Carbuncle::Resolver::Shared::Config
  S = Carbuncle::Resolver::Shared

  def build(upstream, engine: "fiber", telemetry: nil)
    hash = {engine: engine, upstream: upstream}
    hash[:telemetry] = telemetry if telemetry
    C.build(hash)
  end

  def test_off_by_default
    adot = C.build({engine: "fiber"}).upstream.adot
    refute adot.enabled?
    assert_nil adot.state_path
  end

  def test_enabled_with_explicit_state_path
    adot = build({adot: {enabled: true, state_path: "/var/lib/x/adot.json"}}).upstream.adot
    assert adot.enabled?
    assert_equal "/var/lib/x/adot.json", adot.state_path
  end

  def test_state_path_defaults_next_to_the_telemetry_db
    adot = build({adot: {enabled: true}}, telemetry: {db_path: "/var/lib/carbuncle/stats.db"}).upstream.adot
    assert_equal "/var/lib/carbuncle/adot-state.json", adot.state_path
  end

  def test_no_state_path_without_telemetry_db
    adot = build({adot: {enabled: true}}).upstream.adot
    assert adot.enabled?
    assert_nil adot.state_path
  end

  def test_requires_fiber_engine
    %w[ractor].each do |engine|
      err = assert_raises(C::ValidationError) { build({adot: {enabled: true}}, engine: engine) }
      assert_match(/upstream\.adot\.enabled: upstream\.adot requires engine: fiber/, err.message)
    end
  end

  def test_omitted_engine_is_ractor_and_fails
    err = assert_raises(C::ValidationError) { C.build({upstream: {adot: {enabled: true}}}) }
    assert_match(/requires engine: fiber/, err.message)
  end

  def test_rejected_in_forwarding_mode
    upstream = {mode: "forwarding", forwarders: [{address: "192.0.2.1", profile: "opportunistic"}], adot: {enabled: true}}
    err = assert_raises(C::ValidationError) { build(upstream) }
    assert_match(/iterative mode only/, err.message)
  end

  def test_disabled_block_is_fine_anywhere
    adot = C.build({engine: "ractor", upstream: {adot: {enabled: false}}}).upstream.adot
    refute adot.enabled?
  end

  def test_type_errors
    assert_raises(C::ValidationError) { build({adot: {enabled: "yes"}}) }
    assert_raises(C::ValidationError) { build({adot: {enabled: true, state_path: ""}}) }
    assert_raises(C::ValidationError) { build({adot: "on"}) }
  end

  def test_limits_defaults_and_override
    assert_equal 259_200_000, S::LIMITS_V0.adot_persistence_ms
    assert_equal 86_400_000, S::LIMITS_V0.adot_damping_ms
    assert_equal 4000, S::LIMITS_V0.adot_probe_timeout_ms
    assert_equal 1500, S::LIMITS_V0.adot_connect_timeout_ms
    assert_equal 10_000, S::LIMITS_V0.adot_max_servers
    limits = C.build({engine: "fiber", limits: {adot_max_sessions: 8}}).limits
    assert_equal 8, limits.adot_max_sessions
  end
end
