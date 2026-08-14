# frozen_string_literal: true

require "test_helper"
require "socket"

# FiberEngine plain-TCP listener. The DoT listener had E2E coverage from the
# start but :tcp did not, which is how the one-query-per-connection behaviour
# survived: RFC 7766 §6.2.3 lets a client send any number of queries down a
# single connection, and every stub that does so was being cut off after the
# first response. A policy-blocked name isolates the listener (no upstream).
class TestFiberTcpListenerE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber

  def setup
    @port = pick_port
    @engine = nil
    @thread = nil
  end

  def teardown
    @engine&.stop
    @thread&.join(3)
  end

  def pick_port
    s = TCPServer.new("127.0.0.1", 0)
    p = s.addr[1]
    s.close
    p
  end

  def start_engine(limits: S::LIMITS_V0)
    config = S::Config.new(
      {engine: "fiber"},
      listen_specs: [{transport: :tcp, host: "127.0.0.1", port: @port}].freeze,
      limits: limits,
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

  def ask_on(sock, qname, id: 0x55AA)
    q = W.encode(WireBuilder.query(qname: qname, qtype: W::TYPE[:A], id: id))
    sock.write([q.bytesize].pack("n") + q)
    len = sock.read(2)
    return nil if len.nil? || len.bytesize < 2
    body = sock.read(len.unpack1("n"))
    body.nil? ? nil : W.decode(body)
  end

  def test_tcp_listener_answers_blocked_query
    start_engine
    sock = TCPSocket.new("127.0.0.1", @port)
    resp = ask_on(sock, "blocked.example.com.")
    assert_equal 0x55AA, resp.header.id
    assert_equal W::RCODE[:nxdomain], resp.header.rcode
  ensure
    begin
      sock&.close
    rescue
      nil
    end
  end

  # ADR-053: 53/TCP connections persist since ADR-049 too, so the same
  # exhaustion window the DoT cap closed exists here — and on a wider surface,
  # since every client on the network falls back to TCP on truncation.
  def test_tcp_listener_refuses_connections_past_tcp_max_connections
    start_engine(limits: S::LIMITS_V0.with(tcp_max_connections: 1))
    first = TCPSocket.new("127.0.0.1", @port)
    refute_nil ask_on(first, "blocked.example.com.")

    # At capacity the listener closes the socket without reading it. The client
    # sees either a clean EOF or an RST, depending on whether its query bytes
    # were still sitting unread in the receive buffer — both mean "no answer".
    second = TCPSocket.new("127.0.0.1", @port)
    refused = begin
      ask_on(second, "blocked.example.com.")
    rescue Errno::ECONNRESET, Errno::EPIPE
      nil
    end
    assert_nil refused, "over the cap -> connection closed without a response"

    # The established connection keeps working through the refusal.
    assert_equal W::RCODE[:nxdomain], ask_on(first, "blocked.example.com.").header.rcode
  ensure
    [first, second].each do |s|
      s&.close
    rescue
      nil
    end
  end

  def test_tcp_listener_accepts_again_after_a_connection_closes
    start_engine(limits: S::LIMITS_V0.with(tcp_max_connections: 1))
    first = TCPSocket.new("127.0.0.1", @port)
    refute_nil ask_on(first, "blocked.example.com.")
    first.close

    # The slot frees once the server fiber notices EOF and unwinds.
    resp = nil
    wait_until(timeout: 5) do
      sock = TCPSocket.new("127.0.0.1", @port)
      resp = ask_on(sock, "blocked.example.com.")
      sock.close
      !resp.nil?
    rescue Errno::ECONNRESET, Errno::EPIPE
      false
    end
    assert_equal W::RCODE[:nxdomain], resp.header.rcode
  end

  def test_tcp_listener_serves_multiple_queries_on_one_connection
    start_engine
    sock = TCPSocket.new("127.0.0.1", @port)
    3.times do |i|
      resp = ask_on(sock, "blocked.example.com.", id: 0x2000 + i)
      refute_nil resp, "query #{i + 1} on the same connection must be answered"
      assert_equal 0x2000 + i, resp.header.id
      assert_equal W::RCODE[:nxdomain], resp.header.rcode
    end
  ensure
    begin
      sock&.close
    rescue
      nil
    end
  end
end
