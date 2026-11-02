# frozen_string_literal: true

require "test_helper"

# Phase 2 spec §6.3 — the `--write-token PATH` CLI flag (exe/carbuncle-resolver)
# is wired as an override of control.token_file. Engine#start writes the
# startup-generated control token to config.control_token_file, so these tests
# pin the override path the flag depends on: YAML control.token_file, the
# CLI override, and override-wins precedence.
class TestConfig < Minitest::Test
  C = Carbuncle::Resolver::Shared::Config
  P = Carbuncle::Resolver::Pure::Policy
  FIXTURES = File.expand_path("../support/fixtures", __dir__)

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

  # YAML policy.blocklists support. YAML loading leaves the `type` value as a
  # String (symbolize_top only touches keys), so these tests pin that the Config
  # layer coerces it to a Symbol before Pure::Policy.load matches on it.
  def test_blocklists_from_yaml_builds_snapshot
    config = C.build({policy: {blocklists: [{type: :plain, path: "#{FIXTURES}/blocklist.txt"}]}})
    assert_equal :block_nxdomain, P.match(config.initial_snapshot, "blocked.example.com.")
    assert_equal :allow, P.match(config.initial_snapshot, "notlisted.example.com.")
  end

  def test_blocklists_from_yaml_string_type
    config = C.build({policy: {blocklists: [{type: "plain", path: "#{FIXTURES}/blocklist.txt"}]}})
    assert_equal :block_nxdomain, P.match(config.initial_snapshot, "blocked.example.com.")
  end

  def test_blocklists_yaml_bare_string_is_plain
    config = C.build({policy: {blocklists: ["#{FIXTURES}/blocklist.txt"]}})
    assert_equal :block_nxdomain, P.match(config.initial_snapshot, "blocked.example.com.")
  end

  def test_blocklists_yaml_hosts_and_adblock_types
    config = C.build({policy: {blocklists: [
      {type: "hosts", path: "#{FIXTURES}/blocklist-hosts.txt"},
      {type: "adblock", path: "#{FIXTURES}/blocklist-adblock.txt"}
    ]}})
    assert_equal :block_nxdomain, P.match(config.initial_snapshot, "blocked-hosts.example.com.")
    assert_equal :block_nxdomain, P.match(config.initial_snapshot, "blocked-adblock.example.com.")
  end

  def test_blocklists_empty_list_no_block
    config = C.build({policy: {blocklists: []}})
    assert_equal :allow, P.match(config.initial_snapshot, "blocked.example.com.")
  end

  def test_blocklists_override_wins_over_yaml
    config = C.build(
      {policy: {blocklists: [{type: :plain, path: "#{FIXTURES}/blocklist.txt"}]}},
      overrides: {blocklists: [{type: :hosts, path: "#{FIXTURES}/blocklist-hosts.txt"}]}
    )
    assert_equal :block_nxdomain, P.match(config.initial_snapshot, "blocked-hosts.example.com.")
    assert_equal :allow, P.match(config.initial_snapshot, "blocked.example.com.")
  end

  def test_blocklists_invalid_type_raises
    error = assert_raises(C::ValidationError) do
      C.build({policy: {blocklists: [{type: "bogus", path: "#{FIXTURES}/blocklist.txt"}]}})
    end
    assert_match(/policy\.blocklists\[0\]/, error.message)
  end

  def test_blocklists_missing_file_raises
    assert_raises(C::ValidationError) do
      C.build({policy: {blocklists: [{type: "plain", path: "#{FIXTURES}/does-not-exist.txt"}]}})
    end
  end

  # Phase 6 spec F-5: the startup load reports dropped lines like a reload
  # does, to the logger the caller hands in.
  def test_startup_load_reports_dropped_lines_to_the_logger
    Dir.mktmpdir do |dir|
      path = File.join(dir, "hosts.txt")
      File.write(path, "0.0.0.0 ads.example.com\n0.0.0.0 bücher.example\n")
      io = StringIO.new
      logger = Carbuncle::Resolver::Shared::JsonLogger.new(io: io, level: :info, component: "policy_loader")
      C.build({policy: {blocklists: [{type: "hosts", path: path}]}}, logger: logger)
      events = io.string.lines.map { |l| JSON.parse(l) }
      skipped = events.find { |e| e["event"] == "policy.lines_skipped" }
      refute_nil skipped, io.string
      assert_equal({"path" => path, "non_ascii" => 1, "invalid" => 0}, skipped["payload"])
    end
  end

  def test_log_level_for_prefers_the_flag_then_yaml_then_info
    assert_equal :info, C.log_level_for({})
    assert_equal :warn, C.log_level_for({logging: {level: "warn"}})
    assert_equal :error, C.log_level_for({logging: {level: "warn"}}, {log_level: "error"})
    assert_equal :error, C.build({logging: {level: "warn"}}, overrides: {log_level: "error"}).log_level
  end
end
