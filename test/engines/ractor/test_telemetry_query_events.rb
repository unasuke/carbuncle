# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "socket"
require "tmpdir"
require "fileutils"

# Phase 2 spec §6.2 — end-to-end telemetry SQLite integration test.
#
# Spin up the full RactorEngine with telemetry_db_path set, send a UDP
# query whose decision is `block_nxdomain` (so it never needs upstream
# contact), and assert that a row appears in the queries_YYYYMMDD table
# created by TelemetryDB. This exercises Listener -> Iterator -> Listener
# -> TelemetryRactor -> main Ractor inbox (#<<) -> Engine router Thread
# -> writer queue -> Engine writer Thread -> TelemetryDB#insert_query.
class TestTelemetryQueryEvents < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  E = Carbuncle::Resolver::Engines::Ractor

  def setup
    @tmp = Dir.mktmpdir("telemetry_event_test")
    @db_path = File.join(@tmp, "stats.db")

    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    @stub = StubAuthoritative.new(zones: [
      StubAuthoritative::Zone.new(
        name: "example.com.",
        records: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)],
        soa: soa,
        referrals: {}
      )
    ])
    @stub.start
  end

  def teardown
    @engine&.stop
    begin
      @engine_thread&.join(3)
    rescue
      nil
    end
    @stub.stop
    FileUtils.rm_rf(@tmp)
  end

  def test_blocked_query_lands_in_sqlite
    snapshot = P.build(block_exact: ["blocked.example.com"])
    config = build_config(initial_snapshot: snapshot, query_log: :blocked_only)
    @engine = E::Engine.new(config)
    @engine_thread = Thread.new { @engine.start }

    listen_port = config.listen_specs.find { |s| s[:transport] == :udp }[:port]
    wait_until { port_open_udp?(listen_port) }
    # Give telemetry relay / writer Threads a chance to spin up
    sleep 0.2

    query = WireBuilder.query(qname: "blocked.example.com.", qtype: W::TYPE[:A], id: 0x4242)
    response = udp_query(listen_port, W.encode(query))
    assert_equal W::RCODE[:nxdomain], response.header.rcode

    # Wait for the row to flow through main-inbox router + writer + SQLite
    wait_until(timeout: 5) { count_rows >= 1 }

    rows = fetch_all_rows
    assert_equal 1, rows.length
    row = rows.first
    assert_equal "blocked.example.com.", row["qname"]
    assert_equal W::TYPE[:A], row["qtype"]
    assert_equal "block_nxdomain", row["decision"]
    assert_equal "miss", row["cache"]
    assert_equal W::RCODE[:nxdomain], row["rcode"]
    assert_nil row["upstream"]
    assert row["latency_ms"] >= 0
    assert_equal "127.0.0.1", row["client"]
    assert_equal "ractor", row["engine"], "RactorEngine must stamp engine='ractor'"
  end

  def test_blocked_only_mode_drops_allow_rows
    snapshot = P.build(block_exact: ["blocked.example.com"])
    config = build_config(initial_snapshot: snapshot, query_log: :blocked_only)
    @engine = E::Engine.new(config)
    @engine_thread = Thread.new { @engine.start }

    listen_port = config.listen_specs.find { |s| s[:transport] == :udp }[:port]
    wait_until { port_open_udp?(listen_port) }
    sleep 0.2

    # Send a blocked query AND an allow-decision query. Only the blocked
    # one should land in SQLite under blocked_only.
    blocked_q = WireBuilder.query(qname: "blocked.example.com.", qtype: W::TYPE[:A], id: 0x1111)
    allow_q = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A], id: 0x2222)
    udp_query(listen_port, W.encode(blocked_q))
    udp_query(listen_port, W.encode(allow_q))

    wait_until(timeout: 5) { count_rows >= 1 }
    sleep 0.3 # give the allow row a chance to (incorrectly) land
    rows = fetch_all_rows
    qnames = rows.map { |r| r["qname"] }
    assert_includes qnames, "blocked.example.com."
    refute_includes qnames, "example.com.", "allow row should be dropped under blocked_only"
  end

  # Regression for the query.* events added in plan fluffy-sniffing-candy.md:
  # the new query.blocked event also travels through the Telemetry Ractor,
  # but it must NOT reach the SQLite :db_write path — only :record_query
  # rows are persisted. A single blocked query should therefore produce
  # exactly one queries_* row, not two.
  def test_query_blocked_event_does_not_pollute_sqlite
    snapshot = P.build(block_exact: ["blocked.example.com"])
    config = build_config(initial_snapshot: snapshot, query_log: :blocked_only)
    @engine = E::Engine.new(config)
    @engine_thread = Thread.new { @engine.start }

    listen_port = config.listen_specs.find { |s| s[:transport] == :udp }[:port]
    wait_until { port_open_udp?(listen_port) }
    sleep 0.2

    query = WireBuilder.query(qname: "blocked.example.com.", qtype: W::TYPE[:A], id: 0x7777)
    udp_query(listen_port, W.encode(query))

    wait_until(timeout: 5) { count_rows >= 1 }
    sleep 0.3 # allow any stray event to (incorrectly) become a row
    assert_equal 1, count_rows, "query.blocked event must not add an extra SQLite row"
  end

  private

  def build_config(initial_snapshot:, query_log: :blocked_only)
    listen_port = pick_ephemeral_port
    Carbuncle::Resolver::Shared::Config.new(
      {},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: listen_port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: initial_snapshot,
      root_hints: [I::NSCandidate.new(
        name: "a.root-servers.test.",
        addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, @stub.ports["example.com."][:udp]),
        ttl: 3600,
        zone_cut: "."
      )].freeze,
      iterator_count: 2,
      workers_per_listener: 1,
      worker_local_size: 100,
      cache_max_entries: 100,
      refresh_interval: 0,
      log_level: :error,
      control_socket: "/tmp/carbuncle-telemetry-event-test.sock",
      engine: "ractor",
      telemetry_db_path: @db_path,
      telemetry_retention_days: 30,
      query_log: query_log
    )
  end

  def pick_ephemeral_port
    s = UDPSocket.new
    s.bind("127.0.0.1", 0)
    port = s.addr[1]
    s.close
    port
  end

  def wait_until(timeout: 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "wait_until timed out" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end

  def port_open_udp?(port)
    s = UDPSocket.new
    s.connect("127.0.0.1", port)
    true
  rescue
    false
  ensure
    s&.close
  end

  def udp_query(port, packet)
    s = UDPSocket.new
    s.send(packet, 0, "127.0.0.1", port)
    ready, = IO.select([s], nil, nil, 5)
    raise "no response from engine on port #{port}" unless ready
    data, = s.recvfrom(4096)
    W.decode(data)
  ensure
    s&.close
  end

  def open_db_ro
    db = SQLite3::Database.new(@db_path)
    db.results_as_hash = true
    db
  end

  def partition_tables(db)
    db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'queries_%'").map { |r| r["name"] }
  end

  def count_rows
    db = open_db_ro
    begin
      tables = partition_tables(db)
      return 0 if tables.empty?
      tables.sum { |t| db.execute("SELECT COUNT(*) AS c FROM #{t}").first["c"] }
    ensure
      db.close
    end
  rescue SQLite3::CantOpenException
    0
  end

  def fetch_all_rows
    db = open_db_ro
    begin
      tables = partition_tables(db)
      tables.flat_map { |t| db.execute("SELECT * FROM #{t}") }
    ensure
      db.close
    end
  end
end
