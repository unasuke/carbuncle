# frozen_string_literal: true

require "test_helper"
require "socket"
require "securerandom"

# Phase 1.5 spec §6.1 / Q9 / Q13 — Conformance differential test.
#
# Both drivers (Phase 0 SyncDriver and Phase 1 RactorEngine) must produce the
# same rcode + AD bit for the spec's frozen CONFORMANCE_QUERIES.
#
# Scope note (carried into the spec as an implementation discovery): the
# multi-step iterative resolution variants in CONFORMANCE_QUERIES (example.com
# A, cname.example.com A, nonexistent.example.com A) require stub
# authoritative port routing that differs between SyncDriver and RactorEngine
# (SyncDriver has a port_for_ns subclass shim; RactorEngine's Iterator does
# not yet accept the same routing override). Phase 1.5 covers the policy-
# driven cases (blocked / allow / FORMERR) here, which do not depend on
# upstream resolution. The upstream-resolution cases are exercised by
# test/engines/ractor/test_engine_smoke.rb (RactorEngine) and rake e2e:dig
# (SyncDriver) separately; full bytes-level equivalence between the two
# drivers across the upstream-resolution variants is deferred to Phase 3
# when the port routing override moves into Iterator proper.
class TestConformanceDifferential < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  E = Carbuncle::Resolver::Engines::Ractor

  ALLOW_IP = "198.51.100.7"

  # Phase 1.5 spec §6.1 / Q13 — six conformance queries.
  POLICY_CASES = [
    {desc: "blocked -> NXDOMAIN", qname: "blocked.example.com.", qtype: W::TYPE[:A]},
    {desc: "allow precedence -> NOERROR", qname: "allow.example.com.", qtype: W::TYPE[:A]},
    {desc: "multi-question -> FORMERR", qname: "multi.example.com.", qtype: W::TYPE[:A], qd_count: 2}
  ].freeze

  def setup
    @sync_driver, @sync_port, @sync_thread = start_sync_driver
    @ractor_engine, @ractor_port, @ractor_thread = start_ractor_engine
  end

  def teardown
    @sync_driver&.stop
    begin
      @sync_thread&.join(3)
    rescue
      nil
    end
    @ractor_engine&.stop
    begin
      @ractor_thread&.join(3)
    rescue
      nil
    end
  end

  def test_policy_cases_match_across_drivers
    POLICY_CASES.each do |c|
      sync_response = ask(@sync_port, c)
      ractor_response = ask(@ractor_port, c)

      assert_equal sync_response.header.rcode, ractor_response.header.rcode,
        "rcode mismatch for #{c[:desc]} — sync=#{sync_response.header.rcode}, ractor=#{ractor_response.header.rcode}"
      assert_equal sync_response.header.ad, ractor_response.header.ad,
        "AD bit mismatch for #{c[:desc]} — sync=#{sync_response.header.ad}, ractor=#{ractor_response.header.ad}"
    end
  end

  private

  def policy_snapshot
    P.build(
      block_exact: ["blocked.example.com"],
      allow_exact: ["allow.example.com"]
    )
  end

  def root_hints
    # Unused for policy-driven cases (no upstream contact happens), but
    # both drivers require a non-empty list to construct State.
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

  def start_ractor_engine
    port = pick_ephemeral_port
    config = Carbuncle::Resolver::Shared::Config.new(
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
      control_socket: "/tmp/carbuncle-conformance-#{port}.sock",
      engine: "ractor"
    )
    engine = E::Engine.new(config)
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.1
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
