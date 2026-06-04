# frozen_string_literal: true

require "test_helper"

# Phase 2 spec §6.3 — the `--write-token PATH` CLI flag (exe/carbuncle-resolver)
# is wired as an override of control.token_file. Engine#start writes the
# startup-generated control token to config.control_token_file, so these tests
# pin the override path the flag depends on: YAML control.token_file, the
# CLI override, and override-wins precedence.
class TestConfig < Minitest::Test
  C = Carbuncle::Resolver::Shared::Config

  def test_control_token_file_defaults_to_nil
    config = C.build({})
    assert_nil config.control_token_file
  end

  def test_control_token_file_from_yaml
    config = C.build({control: {token_file: "/run/carbuncle/control.token"}})
    assert_equal "/run/carbuncle/control.token", config.control_token_file
  end

  def test_write_token_override_wins_over_yaml
    config = C.build(
      {control: {token_file: "/etc/from-yaml.token"}},
      overrides: {control_token_file: "/run/from-flag.token"}
    )
    assert_equal "/run/from-flag.token", config.control_token_file
  end

  def test_write_token_override_without_yaml
    config = C.build({}, overrides: {control_token_file: "/run/from-flag.token"})
    assert_equal "/run/from-flag.token", config.control_token_file
  end
end
