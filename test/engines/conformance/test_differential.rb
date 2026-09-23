# frozen_string_literal: true

require "test_helper"
require "socket"
require "securerandom"

# Phase 1.5 spec §6.1 / Phase 3 spec §7 — Conformance differential (policy
# cases).
#
# All three drivers — Reference::SyncDriver, FiberEngine, and RactorEngine —
# must produce the same rcode + AD bit for the policy-driven CONFORMANCE_QUERIES
# (blocked / allow precedence / multi-question FORMERR). These cases do not
# contact upstream, so no stub authoritative is needed here; the
# upstream-resolution differential lives in test_upstream_differential.rb
# (Phase 3 lifted the historical "deferred to Phase 3" scope note — the Iterator
# already routes via AddrPort).
class TestConformanceDifferential < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  ER = Carbuncle::Resolver::Engines::Ractor
  EF = Carbuncle::Resolver::Engines::Fiber

  ALLOW_IP = "198.51.100.7"

  POLICY_CASES = [
    {desc: "blocked -> NXDOMAIN", qname: "blocked.example.com.", qtype: W::TYPE[:A]},
    {desc: "allow precedence -> NOERROR", qname: "allow.example.com.", qtype: W::TYPE[:A]},
    {desc: "multi-question -> FORMERR", qname: "multi.example.com.", qtype: W::TYPE[:A], qd_count: 2}
  ].freeze

  # RFC 6303 (ADR-060). The root hint points at 127.0.0.1:53 where nothing
  # answers, so any of these leaking upstream shows up as a SERVFAIL.
  LOCAL_ZONE_CASES = [
    {desc: "RFC 1918 PTR -> AA NXDOMAIN", qname: "1.0.168.192.in-addr.arpa.", qtype: W::TYPE[:PTR]},
    {desc: "::1 PTR -> AA NXDOMAIN", qname: "1.#{(["0"] * 31).join(".")}.ip6.arpa.", qtype: W::TYPE[:PTR]},
    {desc: "apex SOA", qname: "10.in-addr.arpa.", qtype: W::TYPE[:SOA]},
    {desc: "apex NODATA", qname: "d.f.ip6.arpa.", qtype: W::TYPE[:A]}
  ].freeze

  def setup
    @sync_driver, @sync_port, @sync_thread = start_sync_driver
    @fiber_engine, @fiber_port, @fiber_thread = start_fiber_engine
    @ractor_engine, @ractor_port, @ractor_thread = start_ractor_engine
  end

  def teardown
    @sync_driver&.stop
    join(@sync_thread)
    @fiber_engine&.stop
    join(@fiber_thread)
    @ractor_engine&.stop
    join(@ractor_thread)
  end

  def test_policy_cases_match_across_drivers
    POLICY_CASES.each do |c|
      sync = ask(@sync_port, c)
      fiber = ask(@fiber_port, c)
      ractor = ask(@ractor_port, c)

      [["fiber", fiber], ["ractor", ractor]].each do |label, resp|
        assert_equal sync.header.rcode, resp.header.rcode,
          "rcode mismatch for #{c[:desc]} — sync=#{sync.header.rcode}, #{label}=#{resp.header.rcode}"
        assert_equal sync.header.ad, resp.header.ad,
          "AD bit mismatch for #{c[:desc]} — sync=#{sync.header.ad}, #{label}=#{resp.header.ad}"
      end
    end
  end

  def test_local_zone_cases_match_across_drivers
    LOCAL_ZONE_CASES.each do |c|
      sync = ask(@sync_port, c)
      assert_equal 1, sync.header.aa, "sync not authoritative for #{c[:desc]}"
      refute_equal W::RCODE[:servfail], sync.header.rcode, "sync went upstream for #{c[:desc]}"

      [["fiber", ask(@fiber_port, c)], ["ractor", ask(@ractor_port, c)]].each do |label, resp|
        assert_equal sync.header.rcode, resp.header.rcode, "rcode mismatch for #{c[:desc]} (#{label})"
        assert_equal sync.header.aa, resp.header.aa, "AA mismatch for #{c[:desc]} (#{label})"
        assert_equal sync.answers, resp.answers, "answer mismatch for #{c[:desc]} (#{label})"
        assert_equal sync.authority, resp.authority, "authority mismatch for #{c[:desc]} (#{label})"
      end
    end
  end

  private

  def join(thread)
    thread&.join(3)
  rescue
    nil
  end

  def policy_snapshot
    P.build(
      block_exact: ["blocked.example.com"],
      allow_exact: ["allow.example.com"]
    )
  end

  def root_hints
    [I::NSCandidate.new(
      name: "a.root-servers.test.",
      addr: IPAddr.new("127.0.0.1").freeze,
      ttl: 3600, zone_cut: "."
    )]
  end

  def start_sync_driver
    driver = R::SyncDriver.new(
      listen: "127.0.0.1:0",
      root_hints: root_hints,
      limits: S::LIMITS_V0,
      policy_snapshot: policy_snapshot,
      cache: C::LRU.new(capacity: 100),
      logger: S::JsonLogger.new(io: StringIO.new, level: :error)
    )
    thread = Thread.new { driver.start }
    wait_until { driver.listen_port && driver.listen_port > 0 }
    [driver, driver.listen_port, thread]
  end

  def start_fiber_engine
    engine = EF::Engine.new(engine_config(port: pick_ephemeral_port, engine: "fiber", control_socket: nil))
    port = engine.config.listen_specs.first[:port]
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.1
    [engine, port, thread]
  end

  def start_ractor_engine
    port = pick_ephemeral_port
    engine = ER::Engine.new(engine_config(port: port, engine: "ractor", control_socket: "/tmp/carbuncle-conformance-#{port}.sock"))
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.1
    [engine, port, thread]
  end

  def engine_config(port:, engine:, control_socket:)
    S::Config.new(
      {},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: policy_snapshot,
      root_hints: root_hints.freeze,
      iterator_count: 2,
      workers_per_listener: 1,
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

  def ask(port, c)
    packet = build_packet(c)
    s = UDPSocket.new
    s.send(packet, 0, "127.0.0.1", port)
    ready, = IO.select([s], nil, nil, 5)
    raise "no response from port #{port} for #{c[:desc]}" unless ready
    data, = s.recvfrom(4096)
    W.decode(data)
  ensure
    s&.close
  end

  def build_packet(c)
    questions = if c[:qd_count] == 2
      [
        W::Question.new(qname: "a.example.com.", qtype: c[:qtype], qclass: W::CLASS_IN),
        W::Question.new(qname: "b.example.com.", qtype: c[:qtype], qclass: W::CLASS_IN)
      ]
    else
      [W::Question.new(qname: c[:qname], qtype: c[:qtype], qclass: W::CLASS_IN)]
    end
    msg = W::Message.new(
      header: W::Header.new(
        id: SecureRandom.random_number(0xFFFF), qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: questions.size, an_count: 0, ns_count: 0, ar_count: 0
      ),
      questions: questions.freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    W.encode(msg)
  end
end
