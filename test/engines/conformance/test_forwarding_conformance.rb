# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_dot_server"
require "socket"

# Phase 5 DoT (ADR-044). Cross-driver conformance: the Reference, Fiber, and
# Ractor drivers in forwarding mode against the SAME stub DoT upstream must
# return identical responses (rcode + answer set) for the same queries.
class TestForwardingConformance < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  R = Carbuncle::Resolver::Reference
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber
  E = Carbuncle::Resolver::Engines::Ractor

  CASES = {
    "example.com." => {rcode: W::RCODE[:noerror], ip: "192.0.2.1"},
    "host.example.com." => {rcode: W::RCODE[:noerror], ip: "192.0.2.2"},
    "missing.example.com." => {rcode: W::RCODE[:nxdomain], ip: nil}
  }.freeze

  def setup
    @fix = TlsFixtures.self_signed(auth_name: "dot.test")
    @stub = StubDotServer.new(fixture: @fix) do |query|
      q = query.questions.first
      spec = CASES[q.qname.downcase]
      if spec && spec[:ip]
        WireBuilder.response(query: query, aa: 0,
          answers: [W::RR::A.new(name: q.qname, ttl: 60, addr: IPAddr.new(spec[:ip]).freeze)])
      else
        WireBuilder.response(query: query, aa: 0, rcode: W::RCODE[:nxdomain])
      end
    end
    @engines = []
    @threads = []
  end

  def teardown
    @engines.each(&:stop)
    @threads.each { |t|
      begin
        t.join(3)
      rescue
        nil
      end
    }
    @stub&.stop
  end

  def upstream
    S::Config::Upstream.new(mode: :forwarding, forwarders: [
      S::Config::Forwarder.new(address: "127.0.0.1", port: @stub.port, auth_name: nil,
        spki_pins: [@fix[:spki_pin]].freeze, profile: :strict, ca_file: nil)
    ].freeze)
  end

  # --- Reference: direct resolve ---------------------------------------
  def reference_resolve(qname)
    drv = R::SyncDriver.new(
      listen: "127.0.0.1:0", root_hints: [], limits: S::LIMITS_V0,
      policy_snapshot: P.load(sources: [], allowlist: nil, block_mode: :nxdomain),
      cache: C::LRU.new(capacity: 100),
      logger: S::JsonLogger.new(level: :error, component: "test"),
      upstream: upstream
    )
    drv.resolve(WireBuilder.query(qname: qname, qtype: W::TYPE[:A], id: 1))
  end

  # --- Engine over UDP --------------------------------------------------
  def start_engine(klass, name)
    port = pick_port
    config = S::Config.new(
      {engine: name},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: P.load(sources: [], allowlist: nil, block_mode: :nxdomain),
      root_hints: [].freeze, iterator_count: 1, workers_per_listener: 1,
      worker_local_size: 100, cache_max_entries: 100, refresh_interval: 0,
      log_level: :error, control_socket: nil, engine: name, upstream: upstream
    )
    engine = klass.new(config)
    @engines << engine
    @threads << Thread.new { engine.start }
    wait_until { port_responds?(port) }
    port
  end

  def engine_resolve(port, qname)
    s = UDPSocket.new
    s.send(W.encode(WireBuilder.query(qname: qname, qtype: W::TYPE[:A], id: 1)), 0, "127.0.0.1", port)
    raise "no response" unless IO.select([s], nil, nil, 5)
    W.decode(s.recvfrom(4096).first)
  ensure
    s&.close
  end

  def summarize(resp)
    {rcode: resp.header.rcode, ips: resp.answers.select { |rr| rr.is_a?(W::RR::A) }.map { |rr| rr.addr.to_s }.sort}
  end

  def test_three_drivers_agree
    fiber_port = start_engine(F::Engine, "fiber")
    ractor_port = start_engine(E::Engine, "ractor")

    CASES.each_key do |qname|
      ref = summarize(reference_resolve(qname))
      fib = summarize(engine_resolve(fiber_port, qname))
      rac = summarize(engine_resolve(ractor_port, qname))
      assert_equal ref, fib, "fiber disagrees with reference on #{qname}"
      assert_equal ref, rac, "ractor disagrees with reference on #{qname}"
      exp = CASES[qname]
      assert_equal exp[:rcode], ref[:rcode], "reference rcode for #{qname}"
      assert_equal([exp[:ip]].compact, ref[:ips], "reference answer for #{qname}")
    end
  end

  private

  def pick_port
    s = UDPSocket.new
    s.bind("127.0.0.1", 0)
    p = s.addr[1]
    s.close
    p
  end

  def wait_until(timeout: 6)
    deadline = monotonic + timeout
    until yield
      raise "timeout" if monotonic > deadline
      sleep 0.05
    end
  end

  def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def port_responds?(port)
    engine_resolve(port, "example.com.")
    true
  rescue
    false
  end
end
