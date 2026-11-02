# frozen_string_literal: true

require "test_helper"
require "socket"

# Phase 6 spec C-1 (R-26): once a plain-TCP client starts a frame, the rest of
# it must arrive within tcp_listener_read_timeout_ms. Before, the first byte
# ended the idle wait and the reads after it had no deadline, so one byte and
# silence held a tcp_max_connections slot (and kept the engine from stopping)
# until the peer went away.
class TestFiberTcpListenerDeadlineE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber

  READ_TIMEOUT_MS = 300

  def setup
    @port = pick_port
    @engine = nil
    @thread = nil
    @socks = []
  end

  def teardown
    @socks.each do |s|
      s.close
    rescue
      nil
    end
    @engine&.stop
    @thread&.join(3)
  end

  def test_a_half_sent_length_prefix_is_cut_off
    start_engine
    sock = connect
    sock.write("\x00".b) # one byte of the two-byte length
    assert closed_by_server?(sock, within: 3), "server kept a half-sent frame open"
  end

  def test_a_half_sent_body_is_cut_off
    start_engine
    sock = connect
    q = W.encode(WireBuilder.query(qname: "blocked.example.com.", qtype: W::TYPE[:A]))
    sock.write([q.bytesize].pack("n") + q.byteslice(0, 3))
    assert closed_by_server?(sock, within: 3), "server kept a half-sent body open"
  end

  def test_the_slot_frees_after_the_deadline
    start_engine(limits: S::LIMITS_V0.with(tcp_max_connections: 1, tcp_listener_read_timeout_ms: READ_TIMEOUT_MS))
    stuck = connect
    stuck.write("\x00".b)
    resp = nil
    wait_until(timeout: 5) do
      sock = connect
      resp = ask_on(sock, "blocked.example.com.")
      !resp.nil?
    rescue Errno::ECONNRESET, Errno::EPIPE
      false
    end
    assert_equal W::RCODE[:nxdomain], resp.header.rcode
  end

  def test_engine_stops_with_a_half_sent_frame_open
    start_engine(limits: S::LIMITS_V0.with(tcp_listener_read_timeout_ms: 60_000))
    sock = connect
    sock.write("\x00".b)
    sleep 0.2
    @engine.stop
    assert @thread.join(5), "Engine#start did not return with a half-sent frame open"
  end

  # Phase 6 spec C-3 (R-28): running out of fds made accept raise EMFILE, which
  # the listener did not rescue, so it closed its socket and the port stayed
  # dead for the life of the process. It now backs off and keeps listening.
  def test_listener_survives_running_out_of_fds
    start_engine
    server = @engine.instance_variable_get(:@sockets).first[1]
    calls = 0
    server.singleton_class.prepend(Module.new do
      define_method(:accept_nonblock) do |**kw|
        calls += 1
        raise Errno::EMFILE if calls == 1
        super(**kw)
      end
    end)
    resp = ask_on(connect, "blocked.example.com.")
    refute_nil resp, "the listener gave up after EMFILE"
    assert_equal W::RCODE[:nxdomain], resp.header.rcode
    assert_operator calls, :>=, 2
  end

  private

  def start_engine(limits: S::LIMITS_V0.with(tcp_listener_read_timeout_ms: READ_TIMEOUT_MS))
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

  def connect
    s = TCPSocket.new("127.0.0.1", @port)
    @socks << s
    s
  end

  # EOF (or a reset) from the server within `within` seconds.
  def closed_by_server?(sock, within:)
    return false unless sock.wait_readable(within)
    sock.read_nonblock(1, exception: false).nil?
  rescue Errno::ECONNRESET
    true
  end

  def ask_on(sock, qname)
    q = W.encode(WireBuilder.query(qname: qname, qtype: W::TYPE[:A], id: 0x55AA))
    sock.write([q.bytesize].pack("n") + q)
    return nil unless sock.wait_readable(2)
    len = sock.read(2)
    return nil if len.nil? || len.bytesize < 2
    body = sock.read(len.unpack1("n"))
    body.nil? ? nil : W.decode(body)
  end

  def tcp_open?
    s = TCPSocket.new("127.0.0.1", @port)
    s.close
    true
  rescue
    false
  end

  def wait_until(timeout: 5)
    deadline = monotonic + timeout
    until yield
      raise "timeout" if monotonic > deadline
      sleep 0.05
    end
  end

  def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def pick_port
    s = TCPServer.new("127.0.0.1", 0)
    p = s.addr[1]
    s.close
    p
  end
end
