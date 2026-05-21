# frozen_string_literal: true

require "test_helper"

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
end
