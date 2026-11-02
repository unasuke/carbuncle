# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "socket"
require "securerandom"

# Phase 6 spec C-6 (R-21) / ADR-071, 3 drivers: a UDP answer bigger than the
# client's buffer comes back as header + question (+ OPT) with TC=1, so the
# client retries over TCP and gets the whole answer there. Before, every engine
# sent the full datagram whatever the client advertised.
class TestConformanceUdpTruncation < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  ER = Carbuncle::Resolver::Engines::Ractor
  EF = Carbuncle::Resolver::Engines::Fiber

  QNAME = "big.example.com."
  # ~840 bytes: over 512, under the 1232 the resolver advertises upstream.
  TXT_COUNT = 4

  def setup
    @stub = build_stub
    @stub.start
  end

  def teardown
    @stub.stop
  end

  def test_sync_driver
    driver, port, thread = start_sync_driver
    check(port, "sync")
  ensure
    driver&.stop
    join(thread)
  end

  def test_fiber_engine
    engine, port, thread = start_engine(EF::Engine, "fiber", nil)
    check(port, "fiber")
  ensure
    engine&.stop
    join(thread)
  end

  def test_ractor_engine
    port = pick_port
    engine, port, thread = start_engine(ER::Engine, "ractor", "/tmp/carbuncle-udptrunc-#{port}.sock", port: port)
    check(port, "ractor")
  ensure
    engine&.stop
    join(thread)
  end

  private

  def check(port, name)
    plain = ask_udp(port, edns: nil)
    refute_nil plain, "#{name}: no UDP answer"
    assert_equal 1, plain.header.tc, "#{name}: 512-byte client must see TC=1"
    assert_empty plain.answers, "#{name}: no partial RRset"
    assert_equal QNAME, plain.questions.first&.qname

    roomy = ask_udp(port, edns: 1232)
    refute_nil roomy, "#{name}: no EDNS answer"
    assert_equal 0, roomy.header.tc, "#{name}: fits in 1232"
    assert_equal TXT_COUNT, roomy.answers.length
    refute_nil roomy.edns

    tcp = ask_tcp(port)
    refute_nil tcp, "#{name}: no TCP answer"
    assert_equal 0, tcp.header.tc, "#{name}: TCP is never cut"
    assert_equal TXT_COUNT, tcp.answers.length
  end

  def query_bytes(edns:)
    opt = edns && W::Edns.new(udp_size: edns, extended_rcode: 0, version: 0, do_flag: false, options: [].freeze)
    W.encode(W::Message.new(
      header: W::Header.new(id: SecureRandom.random_number(0xFFFF), qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: opt ? 1 : 0),
      questions: [W::Question.new(qname: QNAME, qtype: W::TYPE[:TXT], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: opt
    ))
  end

  def ask_udp(port, edns:)
    s = UDPSocket.new
    s.send(query_bytes(edns: edns), 0, "127.0.0.1", port)
    return nil unless s.wait_readable(8)
    data, = s.recvfrom(65_535)
    W.decode(data)
  ensure
    s&.close
  end

  def ask_tcp(port)
    s = TCPSocket.new("127.0.0.1", port)
    q = query_bytes(edns: nil)
    s.write([q.bytesize].pack("n") + q)
    return nil unless s.wait_readable(8)
    len = s.read(2)
    return nil if len.nil? || len.bytesize < 2
    W.decode(s.read(len.unpack1("n")))
  ensure
    s&.close
  end

  def build_stub
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    records = Array.new(TXT_COUNT) do |i|
      W::RR::TXT.new(name: QNAME, ttl: 60, strings: ["#{i}#{"x" * 200}"].freeze)
    end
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

  def start_engine(klass, name, control_socket, port: pick_port)
    config = S::Config.new(
      {},
      listen_specs: [
        {transport: :udp, host: "127.0.0.1", port: port},
        {transport: :tcp, host: "127.0.0.1", port: port}
      ].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: P.build(block_exact: []),
      root_hints: root_hints.freeze,
      iterator_count: 1,
      workers_per_listener: 1,
      worker_local_size: 100,
      cache_max_entries: 100,
      refresh_interval: 0,
      log_level: :error,
      control_socket: control_socket,
      engine: name
    )
    engine = klass.new(config)
    thread = Thread.new { engine.start }
    wait_until { tcp_open?(port) }
    sleep 0.2
    [engine, port, thread]
  end

  # A port free for both UDP and TCP.
  def pick_port
    loop do
      t = TCPServer.new("127.0.0.1", 0)
      p = t.addr[1]
      u = UDPSocket.new
      begin
        u.bind("127.0.0.1", p)
        return p
      rescue Errno::EADDRINUSE
        next
      ensure
        u.close
        t.close
      end
    end
  end

  def tcp_open?(port)
    TCPSocket.new("127.0.0.1", port).close
    true
  rescue
    false
  end

  def join(thread)
    thread&.join(5)
  rescue
    nil
  end

  def wait_until(timeout: 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "wait_until timed out" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end
end
