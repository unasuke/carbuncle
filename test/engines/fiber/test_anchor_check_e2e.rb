# frozen_string_literal: true

require "test_helper"
require "smart_driver"
require "socket"
require "tempfile"
require_relative "support/fiber_helper"

# Phase 6 spec A-1 / ADR-066 — the FiberEngine checks that the configured trust
# anchor can still validate the live root DNSKEY RRset, and reports the result
# through the control plane `stats` (dnssec_anchor_status /
# dnssec_anchor_checked_at). The check only resolves ". DNSKEY", so the signed
# stub's root zone is enough; no delegation walk is involved.
class TestFiberAnchorCheckE2E < Minitest::Test
  include FiberHelper

  def setup
    @fixture = SmartDriverHarness.build_signed_stub
    @fixture.stub.start
    @anchor_files = []
  end

  def teardown
    stop_fiber_engine(@engine, @thread) if @engine
    @fixture&.stub&.stop
    @anchor_files.each(&:unlink)
  end

  def test_matching_anchor_reports_ok
    start_engine(anchor: @fixture.root_zone.trust_anchor_presentation)
    wait_for_status("ok")
    assert_kind_of Integer, @engine.stats[:dnssec_anchor_checked_at]
  end

  def test_anchor_without_the_signing_key_reports_unhealthy
    # A root zone with fresh keys stands in for a stale anchor: the live root
    # DNSKEY RRset is signed by a key the anchor does not have.
    stale = DnssecSigner::Zone.new(".", now: Process.clock_gettime(Process::CLOCK_REALTIME).to_i)
    start_engine(anchor: stale.trust_anchor_presentation)
    wait_for_status("unhealthy")
  end

  def test_unreachable_root_reports_unknown
    start_engine(anchor: @fixture.root_zone.trust_anchor_presentation, root_port: closed_udp_port)
    wait_for_status("unknown", require_checked: true)
  end

  # A-2: SIGHUP (request_anchor_reload) re-reads the anchor file in the
  # reactor and re-runs the check straight away.
  def test_reload_picks_up_a_fixed_anchor
    stale = DnssecSigner::Zone.new(".", now: Process.clock_gettime(Process::CLOCK_REALTIME).to_i)
    start_engine(anchor: stale.trust_anchor_presentation)
    wait_for_status("unhealthy")
    File.write(@anchor_files.last.path, @fixture.root_zone.trust_anchor_presentation)
    @engine.request_anchor_reload
    wait_for_status("ok")
  end

  def test_reload_of_a_broken_file_keeps_the_old_anchor
    start_engine(anchor: @fixture.root_zone.trust_anchor_presentation)
    wait_for_status("ok")
    good = @engine.trust_anchors
    File.write(@anchor_files.last.path, "this is not a trust anchor\n")
    @engine.request_anchor_reload
    sleep 1.5 # one tick of the anchor task
    assert_same good, @engine.trust_anchors
    assert_equal "ok", @engine.stats[:dnssec_anchor_status]
  end

  # Reloading the anchor re-judges what the old one decided.
  def test_reload_flushes_answers_validated_under_the_old_anchor
    start_engine(anchor: @fixture.root_zone.trust_anchor_presentation)
    wait_for_status("ok")
    key = Carbuncle::Resolver::Pure::Cache::Key.new(name_lc: ".", qtype: W::TYPE[:DNSKEY], qclass: W::CLASS_IN)
    entry = -> { @engine.cache.get(key, now: Process.clock_gettime(Process::CLOCK_MONOTONIC)) }
    # The client's own query stores the answer with its verdict...
    wait_until(timeout: 5) do
      ask(@port, ".", W::TYPE[:DNSKEY])
      entry.call&.dnssec_state == :secure
    end
    @engine.request_anchor_reload
    # ...which the reload throws away. The check that follows the reload may
    # fetch the RRset again, but a fetch stores it unvalidated.
    wait_until(timeout: 5) { entry.call.nil? || entry.call.dnssec_state != :secure }
  end

  def test_stats_keys_absent_without_dnssec
    stub = build_example_stub
    stub.start
    @engine, _port, @thread = start_fiber_engine(stub: stub)
    refute @engine.stats.key?(:dnssec_anchor_status)
    refute @engine.stats.key?(:dnssec_anchor_checked_at)
  ensure
    stub&.stop
  end

  private

  def start_engine(anchor:, root_port: nil)
    file = Tempfile.new(["root_anchor", ".key"])
    file.write(anchor)
    file.close
    @anchor_files << file
    port = pick_ephemeral_port
    dnssec = S::Config::Dnssec.new(trust_anchor: file.path, managed_keys_path: file.path, enabled: true)
    config = S::Config.new(
      {engine: "fiber"},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0.with(upstream_timeout_ms: 300, total_resolve_timeout_ms: 2000),
      initial_snapshot: P.build,
      root_hints: [I::NSCandidate.new(
        name: "a.root-servers.test.",
        addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, root_port || @fixture.stub.ports["."][:udp]),
        ttl: 3600, zone_cut: "."
      )].freeze,
      iterator_count: 1,
      workers_per_listener: 1,
      worker_local_size: 100,
      cache_max_entries: 100,
      refresh_interval: 0,
      log_level: :error,
      control_socket: nil,
      engine: "fiber",
      dnssec: dnssec
    )
    @engine = F::Engine.new(config)
    @thread = Thread.new { @engine.start }
    @port = port
    wait_until { port_open_udp?(port) }
  end

  def wait_for_status(expected, require_checked: false)
    wait_until(timeout: 10) do
      stats = @engine.stats
      stats[:dnssec_anchor_status] == expected && (!require_checked || stats.key?(:dnssec_anchor_checked_at))
    end
    assert_equal expected, @engine.stats[:dnssec_anchor_status]
  end

  def closed_udp_port
    pick_ephemeral_port
  end
end
