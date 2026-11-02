# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "socket"
require "securerandom"

# Phase 6 spec D-3 (R-32) / ADR-049, 3 drivers: a TCP client may send several
# queries down one connection (RFC 7766 §6.2.3). The Fiber and Ractor engines
# have kept connections open since ADR-049; the SyncDriver, the correctness
# oracle, still closed after the first answer, so conformance could not catch
# a regression there. Two shapes: one query after the other, and two frames in
# a single write (the second frame then sits in the driver's read buffer).
class TestConformanceTcpPersistent < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  ER = Carbuncle::Resolver::Engines::Ractor
  EF = Carbuncle::Resolver::Engines::Fiber

  NAMES = {"one.example.com." => "192.0.2.11", "two.example.com." => "192.0.2.22"}.freeze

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
    engine, port, thread = start_engine(ER::Engine, "ractor", "/tmp/carbuncle-tcppersist-#{port}.sock", port: port)
    check(port, "ractor")
  ensure
    engine&.stop
    join(thread)
  end

  private

  def check(port, name)
    sock = TCPSocket.new("127.0.0.1", port)
    one, two = NAMES.keys

    write_frame(sock, query_bytes(one, 0x1111))
    assert_answer(read_frame(sock), one, 0x1111, "#{name}: first query")
    write_frame(sock, query_bytes(two, 0x2222))
    assert_answer(read_frame(sock), two, 0x2222, "#{name}: second query on the same connection")

    # Both frames in one write.
    sock.write(frame(query_bytes(one, 0x3333)) + frame(query_bytes(two, 0x4444)))
    got = [read_frame(sock), read_frame(sock)]
    refute_includes got, nil, "#{name}: pipelined queries"
    by_id = got.to_h { |m| [m.header.id, m] }
    assert_answer(by_id[0x3333], one, 0x3333, "#{name}: pipelined first")
    assert_answer(by_id[0x4444], two, 0x4444, "#{name}: pipelined second")
  ensure
    sock&.close
  end

  def assert_answer(msg, qname, id, label)
    refute_nil msg, "#{label}: no answer (connection closed?)"
    assert_equal id, msg.header.id, label
    assert_equal W::RCODE[:noerror], msg.header.rcode, label
    addrs = msg.answers.select { |rr| rr.is_a?(W::RR::A) }.map { |rr| rr.addr.to_s }
    assert_equal [NAMES.fetch(qname)], addrs, label
  end

  def query_bytes(qname, id)
    W.encode(W::Message.new(
      header: W::Header.new(id: id, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0),
      questions: [W::Question.new(qname: qname, qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    ))
  end

  def frame(bytes) = [bytes.bytesize].pack("n") + bytes

  def write_frame(sock, bytes) = sock.write(frame(bytes))

  def read_frame(sock)
    return nil unless sock.wait_readable(8)
    len = sock.read(2)
    return nil if len.nil? || len.bytesize < 2
    body = sock.read(len.unpack1("n"))
    body && W.decode(body)
  end

  def build_stub
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    records = NAMES.map { |n, ip| W::RR::A.new(name: n, ttl: 60, addr: IPAddr.new(ip).freeze) }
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
