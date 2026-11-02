# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_dot_server"
require "async"
require "minitest/mock"

# Engines::Fiber::DotPool (ADoT spec §4.2): the Result kinds, the one retry on
# a pooled connection the peer closed, and the separate handshake / query
# deadlines.
class TestFiberDotPool < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber

  def setup
    @fix = TlsFixtures.self_signed
    @servers = []
  end

  def teardown
    @servers.each do |s|
      s.stop
    rescue
      nil
    end
  end

  def test_ok_then_reuses_the_connection
    stub = answering_stub
    pool = new_pool
    r1 = r2 = nil
    Async do
      r1 = pool.query(fwd(stub.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
      r2 = pool.query(fwd(stub.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
    end
    assert_equal :ok, r1.kind
    assert r1.new_connection
    assert_match(/\ATLSv1\./, r1.tls_version)
    assert_equal :ok, r2.kind
    assert_equal 1, r2.writes
    refute r2.new_connection, "second query rides the pooled connection"
    assert_equal 1, stub.connection_count
    assert_equal 1, pool.open
  end

  def test_pooled_connection_closed_by_peer_is_replaced_once
    stub = answering_stub
    pool = new_pool
    r1 = r2 = nil
    Async do
      r1 = pool.query(fwd(stub.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
      stub.close_connections
      sleep 0.05
      r2 = pool.query(fwd(stub.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
    end
    assert_equal :ok, r1.kind
    assert_equal :ok, r2.kind, "EOF on the pooled connection must not be a failure"
    assert r2.new_connection
    assert_equal 2, r2.writes, "written once on the dead connection, once on the fresh one"
    assert_equal 2, stub.connection_count
    assert_equal 1, pool.open
  end

  def test_eof_on_a_fresh_connection_is_reported
    stub = StubDotServer.new(fixture: @fix) { |_q| nil } # closes after reading the query
    @servers << stub
    result = nil
    Async { result = new_pool.query(fwd(stub.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000) }
    assert_equal :eof, result.kind
    assert result.new_connection
  end

  def test_connect_refused
    result = nil
    Async { result = new_pool.query(fwd(closed_port), packet, handshake_timeout_ms: 500, query_timeout_ms: 500) }
    assert_equal :connect_refused, result.kind
    refute result.new_connection
    assert_equal 0, result.writes
  end

  def test_connect_timeout
    result = nil
    Socket.stub(:tcp, ->(*_a, **_k) { raise Errno::ETIMEDOUT }) do
      Async { result = new_pool.query(fwd(9), packet, handshake_timeout_ms: 500, query_timeout_ms: 500) }
    end
    assert_equal :connect_timeout, result.kind
  end

  def test_handshake_timeout_uses_the_handshake_deadline
    server = TCPServer.new("127.0.0.1", 0) # accepts via backlog, never speaks TLS
    port = server.addr[1]
    result = nil
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    Async { result = new_pool.query(fwd(port), packet, handshake_timeout_ms: 200, query_timeout_ms: 5000) }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    assert_equal :handshake_timeout, result.kind
    assert_operator elapsed, :<, 2.0
  ensure
    server&.close
  end

  def test_query_timeout_uses_the_query_deadline
    stub = StubDotServer.new(fixture: @fix) do |_q|
      sleep 2
      nil
    end
    @servers << stub
    pool = new_pool
    result = nil
    Async { result = pool.query(fwd(stub.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 200) }
    assert_equal :timeout, result.kind
    assert_equal 0, pool.open, "a timed-out connection is closed, not pooled"
  end

  def test_rejected_response_is_bad_response_and_the_connection_is_closed
    stub = answering_stub
    pool = new_pool
    result = nil
    Async do
      result = pool.query(fwd(stub.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000, validate: ->(_bytes) { false })
    end
    assert_equal :bad_response, result.kind
    refute_nil result.bytes
    assert_equal 0, pool.open, "not pooled"
    refute pool.established?("127.0.0.1", stub.port)
  end

  def test_close_idle_closes_only_that_servers_idle_connections
    a = answering_stub
    b = answering_stub
    pool = new_pool
    Async do
      pool.query(fwd(a.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
      pool.query(fwd(b.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
      pool.close_idle("127.0.0.1", a.port)
    end
    refute pool.established?("127.0.0.1", a.port)
    assert pool.established?("127.0.0.1", b.port)
    assert_equal 1, pool.open
  end

  def test_forget_drops_the_key_and_its_idle_connections
    stub = answering_stub
    pool = new_pool
    Async { pool.query(fwd(stub.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000) }
    assert_equal 1, pool.key_count
    pool.forget("127.0.0.1", stub.port)
    assert_equal 0, pool.key_count
    assert_equal 0, pool.open
  end

  def test_servers_with_the_same_tls_settings_share_one_context
    a = answering_stub
    b = answering_stub
    pool = new_pool
    Async do
      pool.query(fwd(a.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
      pool.query(fwd(b.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
    end
    assert_equal 1, pool.instance_variable_get(:@contexts).size
  end

  # Review finding 4: a connection counts toward `open` from before its
  # connect yields, so concurrent callers checking a cap through may_open
  # cannot all pass while the first connect is still in flight.
  def test_open_counts_a_connect_in_flight
    pool = new_pool
    results = []
    slow_refusal = ->(*_a, **_k) {
      sleep 0.1
      raise Errno::ECONNREFUSED
    }
    Socket.stub(:tcp, slow_refusal) do
      Async do |task|
        [9, 10].map { |port|
          task.async do
            results << pool.query(fwd(port), packet, handshake_timeout_ms: 500, query_timeout_ms: 500,
              may_open: -> { pool.open < 1 }).kind
          end
        }.each(&:wait)
      end
    end
    assert_equal %i[connect_refused no_capacity], results.sort
    assert_equal 0, pool.open, "the reservation is returned when the connect fails"
  end

  def test_may_open_false_yields_no_capacity
    stub = answering_stub
    result = nil
    Async do
      result = new_pool.query(fwd(stub.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000, may_open: -> { false })
    end
    assert_equal :no_capacity, result.kind
    assert_equal 0, stub.connection_count
  end

  def test_established_and_evict_oldest_idle
    a = answering_stub
    b = answering_stub
    pool = new_pool
    evicted = nil
    Async do
      pool.query(fwd(a.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
      sleep 0.02
      pool.query(fwd(b.port), packet, handshake_timeout_ms: 2000, query_timeout_ms: 2000)
      assert pool.established?("127.0.0.1", a.port)
      evicted = pool.evict_oldest_idle
    end
    assert_equal "127.0.0.1", evicted[0]
    assert_equal a.port, evicted[1]
    refute pool.established?("127.0.0.1", a.port)
    assert pool.established?("127.0.0.1", b.port)
    assert_equal 1, pool.open
  end

  private

  # Phase 6 spec C-4 (R-25): waiting for one of a server's connections is
  # bounded; past it the query fails as :pool_timeout without being sent.
  def test_waiting_for_a_busy_pool_times_out
    silent = TCPServer.new("127.0.0.1", 0) # accepts, never speaks TLS
    pool = F::DotPool.new(max_conns_per_key: 1, idle_timeout_ms: 15_000)
    second = nil
    Async do |task|
      holder = task.async { pool.query(fwd(silent.addr[1]), packet, handshake_timeout_ms: 1000, query_timeout_ms: 1000) }
      sleep 0.05 # the holder is now stuck in the handshake, holding the only slot
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      second = pool.query(fwd(silent.addr[1]), packet, handshake_timeout_ms: 1000, query_timeout_ms: 1000, acquire_timeout: 0.1)
      assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 0.5
      holder.wait
    end
    assert_equal :pool_timeout, second.kind
  ensure
    silent&.close
  end

  def new_pool
    F::DotPool.new(max_conns_per_key: 2, idle_timeout_ms: 15_000)
  end

  def answering_stub
    stub = StubDotServer.new(fixture: @fix) { |q| WireBuilder.response(query: q, aa: 1, rcode: 0) }
    @servers << stub
    stub
  end

  def fwd(port)
    S::Config::Forwarder.new(address: "127.0.0.1", port: port, auth_name: nil,
      spki_pins: [].freeze, profile: :opportunistic, ca_file: nil)
  end

  def packet
    W.encode(WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A]))
  end

  def closed_port
    s = TCPServer.new("127.0.0.1", 0)
    port = s.addr[1]
    s.close
    port
  end
end
