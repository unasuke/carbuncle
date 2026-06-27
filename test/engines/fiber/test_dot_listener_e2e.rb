# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "tempfile"

# Phase 5 DoT (ADR-047). FiberEngine inbound DoT listener: a TLS client connects
# on :853-style port, sends a length-framed query, and gets a framed response.
# A policy-blocked name is used so no upstream is needed (isolates the listener).
class TestFiberDotListenerE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber

  def setup
    @fix = TlsFixtures.self_signed(auth_name: "dot.test")
    @cert_f = Tempfile.new(["dot-cert", ".pem"])
    @key_f = Tempfile.new(["dot-key", ".pem"])
    @cert_f.write(@fix[:cert_pem])
    @cert_f.flush
    @key_f.write(@fix[:key_pem])
    @key_f.flush
    @port = pick_port
    @engine = nil
    @thread = nil
  end

  def teardown
    @engine&.stop
    @thread&.join(3)
    @cert_f&.close!
    @key_f&.close!
  end

  def pick_port
    s = TCPServer.new("127.0.0.1", 0)
    p = s.addr[1]
    s.close
    p
  end

  def start_engine
    config = S::Config.new(
      {engine: "fiber"},
      listen_specs: [{transport: :dot, host: "127.0.0.1", port: @port,
                      tls: {cert_path: @cert_f.path, key_path: @key_f.path}}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: P.build(block_exact: ["blocked.example.com"]),
      root_hints: [].freeze, iterator_count: 1, workers_per_listener: 1,
      worker_local_size: 100, cache_max_entries: 100, refresh_interval: 0,
      log_level: :error, control_socket: nil, engine: "fiber"
    )
    @engine = F::Engine.new(config)
    @thread = Thread.new { @engine.start }
    wait_until { tcp_open? }
  end

  def wait_until(timeout: 5)
    deadline = monotonic + timeout
    until yield
      raise "timeout" if monotonic > deadline
      sleep 0.05
    end
  end

  def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def tcp_open?
    s = TCPSocket.new("127.0.0.1", @port)
    s.close
    true
  rescue
    false
  end

  # DoT client: TLS handshake (pin-verified) + framed query/response.
  def dot_ask(qname, qtype: W::TYPE[:A])
    ctx = S::Tls.build_client_context(profile: :strict, auth_name: nil, spki_pins: [@fix[:spki_pin]], ca_file: nil)
    sock = TCPSocket.new("127.0.0.1", @port)
    ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
    ssl.sync_close = true
    ssl.connect
    S::Tls.verify_peer!(ssl, profile: :strict, auth_name: nil, spki_pins: [@fix[:spki_pin]])
    q = W.encode(WireBuilder.query(qname: qname, qtype: qtype, id: 0x55AA))
    ssl.write([q.bytesize].pack("n") + q)
    len = ssl.read(2)
    body = ssl.read(len.unpack1("n"))
    W.decode(body)
  ensure
    ssl&.close
  end

  def test_dot_listener_answers_blocked_query
    start_engine
    resp = dot_ask("blocked.example.com.")
    assert_equal 0x55AA, resp.header.id
    assert_equal W::RCODE[:nxdomain], resp.header.rcode, "blocked name -> NXDOMAIN over DoT"
  end

  def test_dot_listener_serves_repeated_connections
    start_engine
    # One query per connection (matching the plain-TCP listener); the listener
    # keeps serving fresh connections.
    2.times do
      resp = dot_ask("blocked.example.com.")
      assert_equal W::RCODE[:nxdomain], resp.header.rcode
    end
  end
end
