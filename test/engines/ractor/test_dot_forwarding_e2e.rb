# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_dot_server"
require "socket"

# Phase 5 DoT (ADR-044). RactorEngine forwarding mode end-to-end: a UDP client
# query is forwarded to a stub DoT upstream over real TLS, answered, and cached.
class TestRactorDotForwardingE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  S = Carbuncle::Resolver::Shared
  E = Carbuncle::Resolver::Engines::Ractor

  EXAMPLE_IP = "192.0.2.9"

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
    @engine = nil
    @engine_thread = nil
  end

  def teardown
    @engine&.stop
    begin
      @engine_thread&.join(3)
    rescue
      nil
    end
    @stub&.stop
  end

  def forwarder(port)
    S::Config::Forwarder.new(address: "127.0.0.1", port: port, auth_name: nil,
      spki_pins: [@fix[:spki_pin]].freeze, profile: :strict, ca_file: nil)
  end

  def build_config(forwarders:)
    port = pick_port
    S::Config.new(
      {},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: P.load(sources: [], allowlist: nil, block_mode: :nxdomain),
      root_hints: [].freeze, iterator_count: 2, workers_per_listener: 1,
      worker_local_size: 100, cache_max_entries: 100, refresh_interval: 0,
      log_level: :error, control_socket: nil, engine: "ractor",
      upstream: S::Config::Upstream.new(mode: :forwarding, forwarders: forwarders.freeze)
    )
  end

  def start(forwarders:)
    config = build_config(forwarders: forwarders)
    @engine = E::Engine.new(config)
    @engine_thread = Thread.new { @engine.start }
    @port = config.listen_specs.find { |s| s[:transport] == :udp }[:port]
    wait_until { port_responds? }
  end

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

  def port_responds?
    udp_query("ping.test.", timeout: 0.4)
    true
  rescue
    false
  end

  def udp_query(qname, qtype: W::TYPE[:A], id: 0x4242, timeout: 5)
    s = UDPSocket.new
    s.send(W.encode(WireBuilder.query(qname: qname, qtype: qtype, id: id)), 0, "127.0.0.1", @port)
    raise "no response" unless IO.select([s], nil, nil, timeout)
    W.decode(s.recvfrom(4096).first)
  ensure
    s&.close
  end

  def test_forwards_over_dot
    start(forwarders: [forwarder(@stub.port)])
    resp = udp_query("example.com.")
    assert_equal W::RCODE[:noerror], resp.header.rcode
    assert_equal EXAMPLE_IP, resp.answers.find { |rr| rr.is_a?(W::RR::A) }.addr.to_s
  end

  def test_relays_nxdomain
    start(forwarders: [forwarder(@stub.port)])
    resp = udp_query("nope.example.com.")
    assert_equal W::RCODE[:nxdomain], resp.header.rcode
  end

  def test_all_upstreams_down_servfail
    s = TCPServer.new("127.0.0.1", 0)
    dead = s.addr[1]
    s.close
    start(forwarders: [forwarder(dead)])
    resp = udp_query("example.com.")
    assert_equal W::RCODE[:servfail], resp.header.rcode
  end
end
