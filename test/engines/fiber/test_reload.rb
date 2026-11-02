# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "tmpdir"
require "fileutils"
require "json"
require "socket"
require "minitest/mock"
require_relative "support/fiber_helper"

# Phase 3 spec §6.11 / ADR-032 — FiberEngine reload_policy re-reads the local
# blocklist file and swaps the live snapshot (a name newly added to the file is
# blocked after reload).
class TestFiberReload < Minitest::Test
  include FiberHelper

  PARSE_SECONDS = 2.0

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

  # Phase 6 spec F-4 (R-39): the read and parse run on a Thread, so queries are
  # answered while a reload is in progress. The reload is triggered over the
  # control plane, whose handler runs on the reactor like the periodic one;
  # parsing there used to hold every query until it finished.
  def test_queries_are_answered_while_a_reload_parses
    socket = File.join(@tmp, "control.sock")
    engine, port, thread = start_fiber_engine(
      stub: @stub, policy_snapshot: @engine.policy_snapshot, control_socket: socket,
      policy_sources: [{type: :plain, path: @blocklist}], policy_block_mode: :nxdomain
    )
    wait_until { File.exist?(socket) }
    ask(port, "host.example.com.", W::TYPE[:A]) # warm the cache
    gate = Queue.new
    refresh = Carbuncle::Resolver::Shared::PolicyRefresh
    original = refresh.method(:reload)
    # Parsing is CPU work: it never yields to the fiber scheduler. Stand in
    # for a large list with a busy loop.
    slow_reload = lambda do |**kw|
      gate << :parsing
      until_t = Process.clock_gettime(Process::CLOCK_MONOTONIC) + PARSE_SECONDS
      nil while Process.clock_gettime(Process::CLOCK_MONOTONIC) < until_t
      original.call(**kw)
    end
    refresh.stub(:reload, slow_reload) { reload_while_asking(socket, port, gate) }
  ensure
    stop_fiber_engine(engine, thread)
  end

  private

  def reload_while_asking(socket, port, gate)
    rpc = Thread.new do
      conn = UNIXSocket.new(socket)
      conn.puts(JSON.generate({jsonrpc: "2.0", method: "reload_policy", id: 1}))
      conn.gets
    ensure
      conn&.close
    end
    gate.pop
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    r = ask(port, "host.example.com.", W::TYPE[:A])
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    refute_nil r, "no answer while the reload was parsing"
    assert_equal W::RCODE[:noerror], r.header.rcode
    assert_operator elapsed, :<, PARSE_SECONDS / 2, "the answer waited for the parse"
  ensure
    rpc&.join(PARSE_SECONDS + 5)
  end
end
