# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "socket"
require "securerandom"

# Phase 1.5 spec §6.2 / Phase 3 spec §7 — Coalescing conformance, 3 drivers.
#
# 100 concurrent queries for the same qname must collapse to a bounded number
# of upstream queries (observed at the stub authoritative). SyncDriver achieves
# this trivially (single-threaded: the first resolves, the rest hit cache);
# FiberEngine via Async::Condition; RactorEngine via the central CacheRactor
# in-flight table. For the two engines we additionally assert stats[:cache_misses]
# stays ~1 (the dedicated coalescing signal).
class TestConformanceCoalescing < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  ER = Carbuncle::Resolver::Engines::Ractor
  EF = Carbuncle::Resolver::Engines::Fiber

  CONCURRENT = 100
  CONCURRENT_IP = "203.0.113.42"
  # Generous upper bound: a single leader's iterative walk (a few QMin hops)
  # reaches the stub; coalesced/cached followers send nothing. A broken
  # implementation would send ~CONCURRENT.
  UPSTREAM_BOUND = 25

  def setup
    @stub = build_stub
    @stub.start
  end

  def teardown
    @stub.stop
  end

  def test_sync_driver_bounds_upstream_queries
    driver, port, thread = start_sync_driver
    answered, upstream = burst(port)
    assert_answered(answered)
    assert_operator upstream, :<=, UPSTREAM_BOUND, "sync: expected bounded upstream queries, got #{upstream}"
  ensure
    driver&.stop
    join(thread)
  end

  def test_fiber_engine_coalesces
    engine, port, thread = start_fiber_engine
    misses_before = engine.stats[:cache_misses] || 0
    answered, upstream = burst(port)
    misses = (engine.stats[:cache_misses] || 0) - misses_before
    assert_answered(answered)
    assert_operator upstream, :<=, UPSTREAM_BOUND, "fiber: expected bounded upstream queries, got #{upstream}"
    assert_operator misses, :<=, 5, "fiber coalescing: expected ~1 cache miss, got #{misses}"
  ensure
    engine&.stop
    join(thread)
  end

  def test_ractor_engine_coalesces
    engine, port, thread = start_ractor_engine
    misses_before = engine.stats[:cache_misses] || 0
    answered, upstream = burst(port)
    sleep 0.2 # let the Telemetry Ractor drain counter updates
    misses = (engine.stats[:cache_misses] || 0) - misses_before
    assert_answered(answered)
    assert_operator upstream, :<=, UPSTREAM_BOUND, "ractor: expected bounded upstream queries, got #{upstream}"
    assert_operator misses, :<=, 5, "ractor coalescing: expected ~1 cache miss, got #{misses}"
  ensure
    engine&.stop
    join(thread)
  end

  private

  def assert_answered(answered)
    assert_operator answered, :>=, CONCURRENT - 5, "expected ~#{CONCURRENT} answered, got #{answered}"
  end

  def burst(port)
    before = @stub.query_count
    threads = CONCURRENT.times.map do
      Thread.new do
        ask(port, "concurrent.example.com.")
      rescue
        nil
      end
    end
    results = threads.map(&:value)
    answered = results.count { |r| r && r.header.rcode == W::RCODE[:noerror] && !r.answers.empty? }
    [answered, @stub.query_count - before]
  end

  def join(thread)
    thread&.join(5)
  rescue
    nil
  end

  def build_stub
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    records = [
      W::RR::A.new(name: "concurrent.example.com.", ttl: 60, addr: IPAddr.new(CONCURRENT_IP).freeze)
    ]
    StubAuthoritative.new(zones: [
      StubAuthoritative::Zone.new(name: "example.com.", records: records, soa: soa, referrals: {})
    ])
  end

  def root_hints
    [I::NSCandidate.new(
      name: "a.root-servers.test.",
      addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, @stub.ports["example.com."][:udp]),
      ttl: 3600, zone_cut: "."
    )]
  end

  def start_sync_driver
    driver = R::SyncDriver.new(
      listen: "127.0.0.1:0",
      root_hints: root_hints,
      limits: S::LIMITS_V0,
      policy_snapshot: P.build(block_exact: []),
      cache: C::LRU.new(capacity: 100),
      logger: S::JsonLogger.new(io: StringIO.new, level: :error)
    )
    thread = Thread.new { driver.start }
    wait_until { driver.listen_port && driver.listen_port > 0 }
    [driver, driver.listen_port, thread]
  end

  def start_fiber_engine
    engine = EF::Engine.new(engine_config(port: pick_ephemeral_port, engine: "fiber", control_socket: nil, iterators: 1))
    port = engine.config.listen_specs.first[:port]
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.2
    [engine, port, thread]
  end

  def start_ractor_engine
    port = pick_ephemeral_port
    engine = ER::Engine.new(engine_config(port: port, engine: "ractor", control_socket: "/tmp/carbuncle-coalescing-#{port}.sock", iterators: 4))
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.2
    [engine, port, thread]
  end

  def engine_config(port:, engine:, control_socket:, iterators:)
    S::Config.new(
      {},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: P.build(block_exact: []),
      root_hints: root_hints.freeze,
      iterator_count: iterators,
      workers_per_listener: 4,
      worker_local_size: 100,
      cache_max_entries: 100,
      refresh_interval: 0,
      log_level: :error,
      control_socket: control_socket,
      engine: engine
    )
  end

  def pick_ephemeral_port
    s = UDPSocket.new
    s.bind("127.0.0.1", 0)
    p = s.addr[1]
    s.close
    p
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

  def ask(port, qname)
    msg = W::Message.new(
      header: W::Header.new(
        id: SecureRandom.random_number(0xFFFF), qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
      ),
      questions: [W::Question.new(qname: qname, qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    s = UDPSocket.new
    s.send(W.encode(msg), 0, "127.0.0.1", port)
    ready, = IO.select([s], nil, nil, 8)
    return nil unless ready
    data, = s.recvfrom(4096)
    W.decode(data)
  ensure
    s&.close
  end
end
