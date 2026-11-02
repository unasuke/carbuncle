# frozen_string_literal: true

require "test_helper"
require "socket"

# Phase 6 spec D-3 (R-32): the SyncDriver keeps a TCP connection open across
# queries, multiplexed with the listeners in its one select loop, and closes
# it on the same limits as the engines (ADR-049, C-1): idle past
# tcp_listener_idle_timeout_ms, or a frame left half-sent past
# tcp_listener_read_timeout_ms. Blocked names keep the upstream out of it.
class TestSyncDriverTcp < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  R = Carbuncle::Resolver::Reference
  S = Carbuncle::Resolver::Shared

  BLOCKED = "blocked.example.com."

  def setup
    @driver = nil
    @thread = nil
    @socks = []
  end

  def teardown
    @socks.each do |s|
      s.close
    rescue
      nil
    end
    @driver&.stop
    @thread&.join(3)
  end

  def test_an_idle_connection_is_closed_after_the_idle_timeout
    start(tcp_listener_idle_timeout_ms: 300)
    sock = connect
    assert_nxdomain ask_on(sock)
    assert closed_by_server?(sock, within: 3), "idle connection stayed open"
  end

  def test_a_half_sent_frame_is_cut_off_after_the_read_timeout
    start(tcp_listener_read_timeout_ms: 300, tcp_listener_idle_timeout_ms: 60_000)
    sock = connect
    q = query_bytes
    sock.write([q.bytesize].pack("n") + q.byteslice(0, 3))
    assert closed_by_server?(sock, within: 3), "half-sent frame held the connection"
  end

  def test_udp_is_served_while_a_tcp_connection_is_open
    start(tcp_listener_idle_timeout_ms: 60_000)
    sock = connect
    assert_nxdomain ask_on(sock)
    udp = UDPSocket.new
    @socks << udp
    udp.send(query_bytes, 0, "127.0.0.1", @driver.listen_port)
    assert udp.wait_readable(3), "UDP waited on the open TCP connection"
    assert_nxdomain W.decode(udp.recvfrom(4096).first)
    assert_nxdomain ask_on(sock), "the TCP connection still works"
  end

  def test_connections_over_the_cap_are_closed
    start(tcp_max_connections: 1, tcp_listener_idle_timeout_ms: 60_000)
    first = connect
    assert_nxdomain ask_on(first)
    second = connect
    assert closed_by_server?(second, within: 3), "a second connection was kept over the cap"
    assert_nxdomain ask_on(first)
  end

  def test_garbage_closes_the_connection
    start(tcp_listener_idle_timeout_ms: 60_000)
    sock = connect
    sock.write([4].pack("n") + "\xFF\xFF\xFF\xFF".b)
    assert closed_by_server?(sock, within: 3)
  end

  private

  def start(**limits)
    @driver = R::SyncDriver.new(
      listen: "127.0.0.1:0",
      root_hints: [],
      limits: S::LIMITS_V0.with(**limits),
      policy_snapshot: P.build(block_exact: [BLOCKED.chomp(".")]),
      cache: C::LRU.new(capacity: 100),
      logger: S::JsonLogger.new(io: StringIO.new, level: :error)
    )
    @thread = Thread.new { @driver.start }
    wait_until { @driver.listen_port && @driver.listen_port > 0 }
  end

  def connect
    s = TCPSocket.new("127.0.0.1", @driver.listen_port)
    @socks << s
    s
  end

  def query_bytes(id: 0x5A5A)
    W.encode(WireBuilder.query(qname: BLOCKED, qtype: W::TYPE[:A], id: id))
  end

  def ask_on(sock)
    q = query_bytes
    sock.write([q.bytesize].pack("n") + q)
    return nil unless sock.wait_readable(3)
    len = sock.read(2)
    return nil if len.nil? || len.bytesize < 2
    body = sock.read(len.unpack1("n"))
    body && W.decode(body)
  end

  def assert_nxdomain(msg, label = nil)
    refute_nil msg, label
    assert_equal W::RCODE[:nxdomain], msg.header.rcode, label
  end

  def closed_by_server?(sock, within:)
    return false unless sock.wait_readable(within)
    sock.read_nonblock(1, exception: false).nil?
  rescue Errno::ECONNRESET
    true
  end

  def wait_until(timeout: 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "wait_until timed out" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end
end
