# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "tmpdir"
require "fileutils"
require_relative "support/fiber_helper"

# Phase 3 spec §6.11 / ADR-032 — FiberEngine reload_policy re-reads the local
# blocklist file and swaps the live snapshot (a name newly added to the file is
# blocked after reload).
class TestFiberReload < Minitest::Test
  include FiberHelper

  def setup
    @stub = build_example_stub
    @stub.start
    @tmp = Dir.mktmpdir("fiber_reload")
    @blocklist = File.join(@tmp, "blocklist.txt")
    File.write(@blocklist, "blocked.example.com\n")
    sources = [{type: :plain, path: @blocklist}]
    snapshot = Carbuncle::Resolver::Pure::Policy.load(sources: sources, allowlist: nil, block_mode: :nxdomain)
    @engine, @port, @thread = start_fiber_engine(
      stub: @stub, policy_snapshot: snapshot,
      policy_sources: sources, policy_block_mode: :nxdomain
    )
  end

  def teardown
    stop_fiber_engine(@engine, @thread)
    @stub.stop
    FileUtils.rm_rf(@tmp)
  end

  def test_reload_picks_up_new_blocklist_entry
    # host.example.com resolves before the reload.
    r = ask(@port, "host.example.com.", W::TYPE[:A])
    assert_equal W::RCODE[:noerror], r.header.rcode

    # Add host.example.com to the blocklist and reload.
    File.write(@blocklist, "blocked.example.com\nhost.example.com\n")
    @engine.reload_policy

    blocked = ask(@port, "host.example.com.", W::TYPE[:A])
    assert_equal W::RCODE[:nxdomain], blocked.header.rcode, "host.example.com should be blocked after reload"
  end
end
