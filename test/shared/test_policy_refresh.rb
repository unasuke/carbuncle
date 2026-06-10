# frozen_string_literal: true

require "test_helper"
require "tmpdir"
require "fileutils"

# Phase 3 spec §6.11 / §7 / ADR-032 — Shared::PolicyRefresh unit tests.
class TestPolicyRefresh < Minitest::Test
  PR = Carbuncle::Resolver::Shared::PolicyRefresh
  P = Carbuncle::Resolver::Pure::Policy

  def setup
    @tmp = Dir.mktmpdir("policy_refresh")
    @blocklist = File.join(@tmp, "blocklist.txt")
    File.write(@blocklist, "blocked.example.com\n")
    @sources = [{type: :plain, path: @blocklist}]
    @prior = P.load(sources: @sources, allowlist: nil, block_mode: :nxdomain)
  end

  def teardown
    FileUtils.rm_rf(@tmp)
  end

  def test_reload_picks_up_file_changes
    assert_equal :block_nxdomain, P.match(@prior, "blocked.example.com.")
    assert_equal :allow, P.match(@prior, "other.example.com.")

    File.write(@blocklist, "other.example.com\n")
    reloaded = PR.reload(sources: @sources, allowlist: nil, block_mode: :nxdomain, prior: @prior)

    assert_equal :allow, P.match(reloaded, "blocked.example.com."), "removed entry should now be allowed"
    assert_equal :block_nxdomain, P.match(reloaded, "other.example.com."), "added entry should now be blocked"
  end

  def test_reload_keeps_prior_on_failure
    File.delete(@blocklist)
    reloaded = PR.reload(sources: @sources, allowlist: nil, block_mode: :nxdomain, prior: @prior)
    assert_same @prior, reloaded, "a read failure must keep the prior snapshot (all-or-nothing)"
  end

  def test_reload_with_nil_sources_returns_prior
    reloaded = PR.reload(sources: nil, allowlist: nil, block_mode: :nxdomain, prior: @prior)
    assert_same @prior, reloaded
  end

  def test_reload_honors_block_mode
    reloaded = PR.reload(sources: @sources, allowlist: nil, block_mode: :refused, prior: @prior)
    assert_equal :block_refused, P.match(reloaded, "blocked.example.com.")
  end
end
