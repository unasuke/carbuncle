# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_authoritative"
require "tmpdir"
require "json"
require_relative "support/fiber_helper"

# ADoT spec §7.3 — the FiberEngine end to end with upstream.adot on: the
# iterator's :query_ns goes through Fiber::Adot, the state file survives a
# restart, and with ADoT off nothing touches the DoT port. The finer
# behaviours (failure transitions, caps, LRU) are in test_adot.rb.
class TestFiberAdotE2E < Minitest::Test
  include FiberHelper

  def setup
    @stub = StubAuthoritative.new(dot: :serve, zones: build_example_stub.instance_variable_get(:@zones)).start
    @dir = Dir.mktmpdir
    @state_path = File.join(@dir, "adot-state.json")
  end

  def teardown
    stop_fiber_engine(@engine, @thread)
    @stub.stop
    FileUtils.remove_entry(@dir)
  end

  def start(adot_enabled: true)
    port = pick_ephemeral_port
    adot = S::Config::Adot.new(enabled: adot_enabled, state_path: adot_enabled ? @state_path : nil)
    config = S::Config.new(
      {engine: "fiber"},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0, initial_snapshot: P.build(block_exact: []),
      root_hints: root_hints_for(@stub).freeze, iterator_count: 1, workers_per_listener: 1,
      worker_local_size: 100, cache_max_entries: 100, refresh_interval: 0, log_level: :error,
      control_socket: nil, engine: "fiber",
      upstream: S::Config::Upstream.new(mode: :iterative, forwarders: [].freeze, adot: adot)
    )
    dot_port = @stub.ports["example.com."][:dot]
    @engine = F::Engine.new(config, adot_port_for: ->(_addr) { dot_port })
    @thread = Thread.new { @engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.2
    port
  end

  def answer_addrs(resp)
    resp.answers.select { |rr| rr.is_a?(W::RR::A) }.map { |rr| rr.addr.to_s }
  end

  def test_probe_then_dot_only
    port = start
    r1 = ask(port, "host.example.com.", W::TYPE[:A])
    assert_equal ["203.0.113.10"], answer_addrs(r1)
    wait_until { @engine.adot.record_for("127.0.0.1")&.status == :success }
    udp = @stub.count(:udp)
    r2 = ask(port, "concurrent.example.com.", W::TYPE[:A])
    assert_equal ["203.0.113.42"], answer_addrs(r2)
    assert_equal udp, @stub.count(:udp), "resolved over DoT only"
    assert_operator @stub.count(:dot), :>=, 2, "the probe plus the second resolution (QMIN may add more)"
    # Once the probe's handshake is done the server counts as established, so a
    # query arriving while the probe's exchange is in flight may open the
    # second of adot_max_conns_per_server connections.
    assert_operator @stub.count(:dot_connections), :<=, S::LIMITS_V0.adot_max_conns_per_server
    assert_equal [nil], @stub.dot_servernames.uniq, "no SNI on any connection"
    stats = @engine.stats
    assert_equal 1, stats[:adot_servers_success]
    assert_operator stats[:adot_sessions_open], :>=, 1
  end

  def test_state_file_survives_a_restart
    port = start
    ask(port, "host.example.com.", W::TYPE[:A])
    wait_until { @engine.adot.record_for("127.0.0.1")&.status == :success }
    stop_fiber_engine(@engine, @thread)
    saved = JSON.parse(File.read(@state_path))
    assert_equal "success", saved.dig("servers", "127.0.0.1", "dot", "status")

    udp = @stub.count(:udp)
    port = start
    r = ask(port, "cname.example.com.", W::TYPE[:A])
    assert_equal ["203.0.113.10"], answer_addrs(r)
    assert_equal udp, @stub.count(:udp), "DoT from the first query after the restart"
  end

  def test_disabled_never_touches_the_dot_port
    port = start(adot_enabled: false)
    assert_nil @engine.adot
    ask(port, "host.example.com.", W::TYPE[:A])
    ask(port, "concurrent.example.com.", W::TYPE[:A])
    sleep 0.2
    assert_equal 0, @stub.count(:dot_connections)
    refute @engine.stats.key?(:adot_servers_success)
  end
end
