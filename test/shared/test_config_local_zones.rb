# frozen_string_literal: true

require "test_helper"
require "tempfile"

# RFC 6303 locally served zones (ADR-060) — `local_zones` config block.
class TestConfigLocalZones < Minitest::Test
  C = Carbuncle::Resolver::Shared::Config
  LZ = Carbuncle::Resolver::Pure::LocalZones

  def test_on_by_default
    assert_equal LZ::DEFAULT, C.build({}).local_zones
  end

  def test_rfc6303_false_turns_every_zone_off
    assert_empty C.build({local_zones: {rfc6303: false}}).local_zones
  end

  def test_disable_removes_zones_case_and_dot_insensitively
    zones = C.build({local_zones: {disable: ["168.192.IN-ADDR.ARPA", "d.f.ip6.arpa."]}}).local_zones
    refute zones.key?("168.192.in-addr.arpa.")
    refute zones.key?("d.f.ip6.arpa.")
    assert zones.key?("10.in-addr.arpa.")
    assert Ractor.shareable?(zones)
  end

  def test_disable_rejects_non_rfc6303_zones
    err = assert_raises(C::ValidationError) { C.build({local_zones: {disable: ["192.168.in-addr.arpa"]}}) }
    assert_match(/local_zones\.disable\[0\]: not an RFC 6303 zone/, err.message)
  end

  def test_rejects_non_boolean_and_non_list
    assert_raises(C::ValidationError) { C.build({local_zones: {rfc6303: "no"}}) }
    assert_raises(C::ValidationError) { C.build({local_zones: {disable: "10.in-addr.arpa"}}) }
  end

  def test_yaml_round_trip
    Tempfile.create(["carbuncle", ".yml"]) do |f|
      f.write(<<~YAML)
        local_zones:
          disable:
            - 168.192.in-addr.arpa
      YAML
      f.flush
      zones = C.build(C.load_yaml(f.path)).local_zones
      refute zones.key?("168.192.in-addr.arpa.")
      assert zones.key?("10.in-addr.arpa.")
    end
  end
end
