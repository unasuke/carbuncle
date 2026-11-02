# frozen_string_literal: true

require "test_helper"
require "tmpdir"

class TestPolicyMatcher < Minitest::Test
  P = Carbuncle::Resolver::Pure::Policy

  def test_exact_match
    snap = P.build(block_exact: ["bad.example.com"])
    assert_equal :block_nxdomain, P.match(snap, "bad.example.com.")
    assert_equal :allow, P.match(snap, "good.example.com.")
  end

  def test_suffix_match
    snap = P.build(block_suffix: ["example.com"])
    assert_equal :block_nxdomain, P.match(snap, "bad.example.com.")
    assert_equal :block_nxdomain, P.match(snap, "deeper.bad.example.com.")
    assert_equal :block_nxdomain, P.match(snap, "example.com.")
  end

  def test_allowlist_beats_blocklist
    snap = P.build(
      block_suffix: ["example.com"],
      allow_exact: ["safe.example.com"]
    )
    assert_equal :allow, P.match(snap, "safe.example.com.")
    assert_equal :block_nxdomain, P.match(snap, "bad.example.com.")
  end

  def test_allow_suffix_beats_block
    snap = P.build(
      block_suffix: ["example.com"],
      allow_suffix: ["dept.example.com"]
    )
    assert_equal :allow, P.match(snap, "dept.example.com.")
    assert_equal :allow, P.match(snap, "x.dept.example.com.")
    assert_equal :block_nxdomain, P.match(snap, "evil.example.com.")
  end

  def test_block_mode_null
    snap = P.build(block_exact: ["bad.example.com"], block_mode: :null)
    assert_equal :block_null, P.match(snap, "bad.example.com.")
  end

  def test_block_mode_refused
    snap = P.build(block_exact: ["bad.example.com"], block_mode: :refused)
    assert_equal :block_refused, P.match(snap, "bad.example.com.")
  end

  def test_case_insensitive
    snap = P.build(block_exact: ["bad.example.com"])
    assert_equal :block_nxdomain, P.match(snap, "BaD.ExAmPlE.CoM.")
  end

  # Phase 6 spec F-5 (R-40): Policy.load turns `*.` entries into suffix rules
  # (the name itself included) and warns once per source about what it
  # dropped.
  def load_files(block_text, allow_text: nil, type: :plain)
    Dir.mktmpdir do |dir|
      block = File.join(dir, "block.txt")
      File.write(block, block_text)
      allow = allow_text && File.join(dir, "allow.txt").tap { |p| File.write(p, allow_text) }
      logged = []
      logger = Object.new
      logger.define_singleton_method(:warn) { |event, **payload| logged << [event, payload] }
      snap = P.load(sources: [{type: type, path: block}], allowlist: allow && {path: allow},
        block_mode: :nxdomain, logger: logger)
      yield snap, logged, block, allow
    end
  end

  def test_wildcard_line_blocks_the_name_and_its_subdomains
    load_files("*.ads.example\n") do |snap, logged|
      assert_equal :block_nxdomain, P.match(snap, "ads.example.")
      assert_equal :block_nxdomain, P.match(snap, "x.y.ads.example.")
      assert_equal :allow, P.match(snap, "notads.example.")
      assert_empty logged
    end
  end

  def test_hosts_wildcard_is_a_suffix_rule_too
    load_files("0.0.0.0 *.ads.example\n", type: :hosts) do |snap, _|
      assert_equal :block_nxdomain, P.match(snap, "x.ads.example.")
    end
  end

  def test_allowlist_wildcard_allows_the_subtree
    load_files("*.example.com\n", allow_text: "*.safe.example.com\n") do |snap, _|
      assert_equal :allow, P.match(snap, "a.safe.example.com.")
      assert_equal :allow, P.match(snap, "safe.example.com.")
      assert_equal :block_nxdomain, P.match(snap, "bad.example.com.")
    end
  end

  def test_dropped_lines_are_warned_once_per_source
    load_files("bücher.example\nfoo*.example\nok.example\n", allow_text: "例え.jp\n") do |_, logged, block, allow|
      assert_equal [
        ["policy.lines_skipped", {path: block, non_ascii: 1, invalid: 1}],
        ["policy.lines_skipped", {path: allow, non_ascii: 1, invalid: 0}]
      ], logged
    end
  end
end
