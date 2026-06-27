# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_dot_server"

# Phase 5 DoT (ADR-044). FiberEngine forwarding mode end-to-end: a UDP client
# query is forwarded to a stub DoT upstream over real TLS and the answer is
# returned + cached.
class TestFiberDotForwardingE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber

  EXAMPLE_IP = "192.0.2.7"

  def setup
    @fix = TlsFixtures.self_signed(auth_name: "dot.test")
    @stub = StubDotServer.new(fixture: @fix) do |query|
      q = query.questions.first
      if q.qname.downcase == "example.com." && q.qtype == W::TYPE[:A]
        WireBuilder.response(query: query, aa: 0,
          answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new(EXAMPLE_IP).freeze)])
      else
        WireBuilder.response(query: query, aa: 0, rcode: W::RCODE[:nxdomain])
      end
    end
    @port = pick_port
    @engine = nil
    @thread = nil
  end

  def teardown
    @engine&.stop
    @thread&.join(3)
    @stub&.stop
  end

  def pick_port
    s = UDPSocket.new
    s.bind("127.0.0.1", 0)
    p = s.addr[1]
    s.close
    p
  end

  def forwarder(port)
    S::Config::Forwarder.new(address: "127.0.0.1", port: port, auth_name: nil,
      spki_pins: [@fix[:spki_pin]].freeze, profile: :strict, ca_file: nil)
  end

  def start_engine(forwarders:)
    config = S::Config.new(
      {engine: "fiber"},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: @port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: P.load(sources: [], allowlist: nil, block_mode: :nxdomain),
      root_hints: [].freeze, iterator_count: 1, workers_per_listener: 1,
      worker_local_size: 100, cache_max_entries: 100, refresh_interval: 0,
      log_level: :error, control_socket: nil, engine: "fiber",
      upstream: S::Config::Upstream.new(mode: :forwarding, forwarders: forwarders.freeze)
    )
    @engine = F::Engine.new(config)
    @thread = Thread.new { @engine.start }
    wait_until { port_open? }
  end

  def wait_until(timeout: 5)
    deadline = monotonic + timeout
    until yield
      raise "timeout" if monotonic > deadline
      sleep 0.05
    end
  end

  def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def port_open?
    ask("ping.test.", W::TYPE[:A], timeout: 0.3)
    true
  rescue
    false
  end

  def ask(qname, qtype, timeout: 2)
    sock = UDPSocket.new
    sock.connect("127.0.0.1", @port)
    q = WireBuilder.query(qname: qname, qtype: qtype, id: 0x4242)
    sock.send(W.encode(q), 0)
    raise "no response" unless sock.wait_readable(timeout)
    W.decode(sock.recvfrom(4096).first)
  ensure
    sock&.close
  end

  def test_forwards_over_dot
    start_engine(forwarders: [forwarder(@stub.port)])
    resp = ask("example.com.", W::TYPE[:A])
    assert_equal W::RCODE[:noerror], resp.header.rcode
    a = resp.answers.find { |rr| rr.is_a?(W::RR::A) }
    assert_equal EXAMPLE_IP, a.addr.to_s
  end

  def test_caches_forwarded_answer
    start_engine(forwarders: [forwarder(@stub.port)])
    ask("example.com.", W::TYPE[:A])
    n = @stub.queries.size
    resp = ask("example.com.", W::TYPE[:A])
    assert_equal EXAMPLE_IP, resp.answers.find { |rr| rr.is_a?(W::RR::A) }.addr.to_s
    assert_equal n, @stub.queries.size, "cached: no new upstream query"
  end

  def test_all_upstreams_down_servfail
    s = TCPServer.new("127.0.0.1", 0)
    dead = s.addr[1]
    s.close
    start_engine(forwarders: [forwarder(dead)])
    resp = ask("example.com.", W::TYPE[:A])
    assert_equal W::RCODE[:servfail], resp.header.rcode
  end
end
