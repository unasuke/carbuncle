# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "socket"
require "securerandom"

# Phase 1.5 spec §6.2 / Phase 1 Q29 — Coalescing 観測テスト
#
# 100 並列で同じ qname を投げて、CacheRactor の in-flight coalescing が
# 上流向け iterate を 1 本だけに集約することを確認する。
#
# Phase 1.5 では「上流向け iterate が 1 本だけ」を直接計測するため、
# Engine 内に counter を露出していないので、Telemetry の cache.miss event を
# 増やしておいて 1 件だけ確認する代わりに、Engine#stats の `cache_misses`
# カウンタが 1 だけ増えることで coalescing が効いていることを観察する。
# (allow query なので block path 経由ではなく実 cache flow を通る)
class TestConformanceCoalescing < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  E = Carbuncle::Resolver::Engines::Ractor

  CONCURRENT = 100

  def setup
    @stub = build_stub
    @stub.start
    @engine, @port, @engine_thread = start_engine
  end

  def teardown
    @engine&.stop
    begin
      @engine_thread&.join(3)
    rescue
      nil
    end
    @stub.stop
  end

  CONCURRENT_IP = "203.0.113.42"

  def build_stub
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    records = [
      W::RR::A.new(name: "concurrent.example.com.", ttl: 60, addr: IPAddr.new(CONCURRENT_IP).freeze)
    ]
    StubAuthoritative.new(zones: [
      StubAuthoritative::Zone.new(
        name: "example.com.", records: records, soa: soa, referrals: {}
      )
    ])
  end

  def test_concurrent_queries_share_single_upstream_iterate
    # Drain stats first
    stats_before = @engine.stats
    misses_before = stats_before[:cache_misses] || 0
    receives_before = stats_before[:queries_received] || 0

    threads = CONCURRENT.times.map do
      Thread.new do
        ask("concurrent.example.com.", W::TYPE[:A])
      rescue
        nil
      end
    end
    threads.each(&:join)

    sleep 0.2 # give Telemetry Ractor a moment to drain counter updates

    stats_after = @engine.stats
    misses_after = stats_after[:cache_misses] || 0
    receives_after = stats_after[:queries_received] || 0

    queries = receives_after - receives_before
    misses = misses_after - misses_before

    # Each Listener call increments queries_received; 100 concurrent UDP
    # queries should all land on Listener Ractors.
    assert_operator queries, :>=, CONCURRENT - 5,
      "expected ~#{CONCURRENT} queries_received, got delta=#{queries}"

    # cache_misses counts the number of Iterator-driven iterate() invocations
    # that asked the central Cache and got :iterate (not :wait / :cache_hit).
    # Phase 1 spec §6.4 has Iterator emit [:increment, :cache_misses] only on
    # :iterate branches. Coalescing means most concurrent queries return :wait,
    # so cache_misses delta should be ~1, not ~100.
    assert_operator misses, :<=, 5,
      "expected ~1 cache miss after coalescing, got delta=#{misses}"
  end

  private

  def policy_snapshot
    P.build(block_exact: ["blocked.example.com"])
  end

  def root_hints
    # Point directly at the single-zone stub via AddrPort (port info baked into
    # the NSCandidate so Iterator's udp_send_recv finds the right port without
    # the Phase 0-style SmartDigDriver port-routing shim).
    [I::NSCandidate.new(
      name: "a.root-servers.test.",
      addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, @stub.ports["example.com."][:udp]),
      ttl: 3600, zone_cut: "."
    )]
  end

  def start_engine
    port = pick_ephemeral_port
    config = Carbuncle::Resolver::Shared::Config.new(
      {},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: policy_snapshot,
      root_hints: root_hints.freeze,
      iterator_count: 4,
      workers_per_listener: 4,
      worker_local_size: 100,
      cache_max_entries: 100,
      refresh_interval: 0,
      log_level: :error,
      control_socket: "/tmp/carbuncle-coalescing-#{port}.sock",
      engine: "ractor"
    )
    engine = E::Engine.new(config)
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.2
    [engine, port, thread]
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

  def ask(qname, qtype)
    packet = build_packet(qname, qtype)
    s = UDPSocket.new
    s.send(packet, 0, "127.0.0.1", @port)
    ready, = IO.select([s], nil, nil, 8)
    return nil unless ready
    data, = s.recvfrom(4096)
    W.decode(data)
  ensure
    s&.close
  end

  def build_packet(qname, qtype)
    msg = W::Message.new(
      header: W::Header.new(
        id: SecureRandom.random_number(0xFFFF), qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
      ),
      questions: [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    W.encode(msg)
  end
end
