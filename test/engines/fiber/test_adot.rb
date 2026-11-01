# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_authoritative"
require "tmpdir"
require "async"

# Engines::Fiber::Adot against real sockets (ADoT spec §6 / §7.3): the probe,
# DoT-only sends, the failure transitions of §6.2.1, the connection and probe
# caps, the LRU, and shutdown. Each server is a StubAuthoritative on its own
# loopback address, because ADoT keeps its state per IP. The Do53 path is a
# plain UDP exchange with the same stub, so the stub's counters show exactly
# what went out in cleartext and what over DoT.
class TestFiberAdot < Minitest::Test
  A = Carbuncle::Resolver::Pure::Adot
  W = Carbuncle::Resolver::Pure::Wire
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber
  R = Carbuncle::Resolver::Reference

  class FakeEngine
    attr_reader :logs, :observed

    def initialize
      @logs = []
      @observed = Hash.new(0)
      @stopped = false
    end

    def log(level, name, **payload)
      @logs << [level, name, payload]
    end

    def observe_adot(key)
      @observed[key] += 1
    end

    def stopped? = @stopped

    def stop! = (@stopped = true)
  end

  def setup
    @stubs = []
    @engine = FakeEngine.new
  end

  def teardown
    @stubs.each(&:stop)
  end

  def stub_server(n, dot: :serve)
    soa = W::RR::SOA.new(name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1_209_600, minimum: 300)
    records = [W::RR::A.new(name: "host.example.com.", ttl: 60, addr: IPAddr.new("203.0.113.10").freeze)]
    stub = StubAuthoritative.new(host: "127.0.0.#{n}", dot: dot, zones: [
      StubAuthoritative::Zone.new(name: "example.com.", records: records, soa: soa, referrals: {})
    ]).start
    @stubs << stub
    stub
  end

  def addr_of(stub)
    R::CLI::AddrPort.new(IPAddr.new(stub.host).freeze, stub.ports["example.com."][:udp])
  end

  def new_adot(limits: {}, state_path: nil)
    base = S::LIMITS_V0.with(adot_probe_timeout_ms: 500, adot_connect_timeout_ms: 500, upstream_timeout_ms: 500)
    by_host = ->(addr) { @stubs.find { |s| s.host == addr.to_s }&.ports&.dig("example.com.", :dot) }
    F::Adot.new(engine: @engine, limits: base.with(**limits), state_path: state_path, port_for: by_host)
  end

  def packet(id: rand(0xffff))
    W.encode(WireBuilder.query(qname: "host.example.com.", qtype: W::TYPE[:A], id: id))
  end

  # Do53 via UDP to the stub, as the iterator's own path would.
  def do53(addr, pkt)
    ->(_transport) { udp_exchange(addr, pkt) }
  end

  def udp_exchange(addr, pkt)
    s = UDPSocket.new
    s.connect(addr.ip.to_s, addr.port)
    s.send(pkt, 0)
    s.wait_readable(1) ? s.recv(4096) : nil
  ensure
    s&.close
  end

  def ask(adot, addr, pkt = packet)
    adot.send_recv(addr, pkt, :udp, &do53(addr, pkt))
  end

  def wait_for(timeout: 3)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "timed out waiting" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.02
    end
  end

  # Mirrors the engine: stop is flagged, the save loop notices and exits, and
  # shutdown runs once the reactor is done.
  def run_async(adot)
    engine = @engine
    Async do |task|
      adot.start(task)
      yield task
    ensure
      engine.stop!
    end.wait
  ensure
    adot.shutdown
  end

  def status(adot, stub)
    adot.record_for(stub.host)&.status
  end

  def test_first_query_is_do53_plus_probe_then_dot_only
    stub = stub_server(2)
    adot = new_adot
    addr = addr_of(stub)
    first = second = nil
    run_async(adot) do
      first = ask(adot, addr)
      assert_equal 1, stub.count(:udp)
      wait_for { status(adot, stub) == :success }
      assert_equal 1, stub.count(:dot), "the probe sends the triggering query over DoT"
      second = ask(adot, addr)
    end
    refute_nil first
    assert A.response_matches?(packet(id: W.decode(second).header.id), second)
    assert_equal 1, stub.count(:udp), "no Do53 once the server is known to speak DoT"
    assert_equal 2, stub.count(:dot)
    assert_equal 1, stub.count(:dot_connections), "the probe's connection is reused"
    assert_equal [nil], stub.dot_servernames, "no SNI (RFC 9539 §4.6.3.3)"
    assert_equal 1, @engine.observed["probe_ok"]
    assert_equal 2, @engine.observed["sent_encrypted"]
    assert_equal 1, @engine.observed["sent_cleartext"]
    assert_equal 1, @engine.observed["handshake_ok"]
    assert(@engine.logs.any? { |l| l[0] == :info && l[1] == "iterator.adot_probe_ok" && l[2][:ns_addr] == stub.host })
  end

  def test_refused_server_is_damped
    stub = stub_server(3)
    stub.close_dot
    adot = new_adot
    addr = addr_of(stub)
    run_async(adot) do
      ask(adot, addr)
      wait_for { status(adot, stub) == :fail }
      3.times { ask(adot, addr) }
    end
    assert_equal 4, stub.count(:udp)
    assert_equal 1, @engine.observed["handshake_fail"], "no second attempt within damping"
    assert(@engine.logs.any? { |l| l[0] == :debug && l[1] == "iterator.adot_probe_fail" && l[2][:reason] == "connect_refused" })
  end

  def test_handshake_only_server_never_becomes_success
    stub = stub_server(4, dot: :handshake_only)
    adot = new_adot
    run_async(adot) do
      ask(adot, addr_of(stub))
      wait_for { status(adot, stub) == :fail }
    end
    assert_equal 0, @engine.observed["probe_ok"]
  end

  def test_stalled_handshake_is_a_timeout
    stub = stub_server(5, dot: :stall)
    adot = new_adot
    run_async(adot) do
      ask(adot, addr_of(stub))
      wait_for { status(adot, stub) == :timeout }
    end
  end

  def test_failure_on_an_established_server_falls_back_within_the_call
    stub = stub_server(6)
    adot = new_adot
    addr = addr_of(stub)
    result = nil
    run_async(adot) do
      ask(adot, addr)
      wait_for { status(adot, stub) == :success }
      stub.dot_mode = :reset
      pkt = packet
      result = ask(adot, addr, pkt)
      assert A.response_matches?(pkt, result), "answered over Do53 in the same call"
    end
    assert_equal :fail, status(adot, stub)
    assert_equal 2, stub.count(:udp)
    assert_equal 1, @engine.observed["fallback"]
    assert(@engine.logs.any? { |l| l[1] == "iterator.adot_query_fail" && l[2][:reason] == "eof" })
  end

  def test_bad_response_is_a_transport_failure
    stub = stub_server(7)
    adot = new_adot
    addr = addr_of(stub)
    run_async(adot) do
      ask(adot, addr)
      wait_for { status(adot, stub) == :success }
      stub.dot_mode = :bad_txid
      pkt = packet
      assert A.response_matches?(pkt, ask(adot, addr, pkt))
    end
    assert_equal :fail, status(adot, stub)
    assert(@engine.logs.any? { |l| l[1] == "iterator.adot_query_fail" && l[2][:reason] == "bad_response" })
  end

  # Review finding 6: the connection that returned the bad response must not
  # go back to the pool, or `established?` keeps the server on DoT-only and
  # every later query pays a DoT round trip before falling back.
  def test_bad_response_drops_the_connection_and_the_server_is_damped
    stub = stub_server(28)
    adot = new_adot
    addr = addr_of(stub)
    run_async(adot) do
      ask(adot, addr)
      wait_for { status(adot, stub) == :success }
      stub.dot_mode = :bad_txid
      dot_before = stub.count(:dot)
      3.times { ask(adot, addr) }
      assert_equal dot_before + 1, stub.count(:dot), "only the first query tried DoT"
    end
    assert_equal 1, @engine.observed["fallback"]
    assert_equal 0, adot.stats[:adot_sessions_open]
  end

  def test_server_closing_idle_connections_is_not_a_failure
    stub = stub_server(8)
    adot = new_adot
    addr = addr_of(stub)
    run_async(adot) do
      ask(adot, addr)
      wait_for { status(adot, stub) == :success }
      stub.close_idle_dot_connections
      sleep 0.05
      ask(adot, addr)
    end
    assert_equal :success, status(adot, stub)
    assert_equal 1, stub.count(:udp), "no Do53 after a clean close"
    assert_equal 2, stub.count(:dot_connections)
  end

  def test_sessions_cap_evicts_idle_then_refuses_when_all_busy
    a = stub_server(9)
    b = stub_server(10)
    adot = new_adot(limits: {adot_max_sessions: 1})
    run_async(adot) do |task|
      ask(adot, addr_of(a))
      wait_for { status(adot, a) == :success }
      ask(adot, addr_of(b)) # probe for b evicts a's idle connection
      wait_for { status(adot, b) == :success }
      assert(@engine.logs.any? { |l| l[1] == "iterator.adot_session_evicted" && l[2][:ns_addr] == a.host })
      # Hold b's only connection busy, then ask a (success, no connection).
      b.dot_mode = :handshake_only
      busy = task.async { ask(adot, addr_of(b)) }
      sleep 0.1
      udp_before = a.count(:udp)
      ask(adot, addr_of(a))
      assert_equal udp_before + 1, a.count(:udp), "no session available: Do53"
      assert_equal 1, adot.stats[:adot_sessions_exhausted]
      assert_equal :success, status(adot, a), "exhaustion is not a failure"
      busy.wait
    end
  end

  def test_per_server_cap_waits_instead_of_falling_back
    stub = stub_server(11)
    adot = new_adot(limits: {adot_max_conns_per_server: 1})
    addr = addr_of(stub)
    run_async(adot) do |task|
      ask(adot, addr)
      wait_for { status(adot, stub) == :success }
      2.times.map { task.async { ask(adot, addr) } }.each(&:wait)
    end
    assert_equal 1, stub.count(:udp)
    assert_equal 3, stub.count(:dot)
    assert_equal 1, stub.count(:dot_connections)
  end

  def test_probe_queue_runs_one_queues_one_drops_one
    stubs = [12, 13, 14].map { |n| stub_server(n, dot: :stall) }
    adot = new_adot(limits: {adot_max_concurrent_probes: 1, adot_probe_queue_max: 1})
    run_async(adot) do
      stubs.each { |s| ask(adot, addr_of(s)) }
      assert_equal 1, adot.stats[:adot_probes_queued]
      assert_equal 1, adot.stats[:adot_probes_dropped]
      wait_for { status(adot, stubs[1]) == :timeout }
    end
    assert_equal :timeout, status(adot, stubs[0])
    assert_nil status(adot, stubs[2]), "a dropped probe leaves no trace"
  end

  def test_state_table_is_lru_bounded
    stubs = [15, 16, 17].map { |n| stub_server(n) }
    stubs.each(&:close_dot)
    adot = new_adot(limits: {adot_max_servers: 2})
    run_async(adot) do
      stubs.each do |s|
        ask(adot, addr_of(s))
        wait_for { status(adot, s) == :fail }
      end
    end
    assert_nil adot.record_for(stubs[0].host)
    refute_nil adot.record_for(stubs[2].host)
    # Review finding 1: the pool forgets an evicted server too, so its
    # bookkeeping is bounded by adot_max_servers rather than by every address
    # a referral ever named.
    assert_operator adot.pool.key_count, :<=, 2
  end

  def test_shutdown_cuts_probes_short_and_saves_state
    Dir.mktmpdir do |dir|
      path = File.join(dir, "adot-state.json")
      good = stub_server(18)
      slow = stub_server(19, dot: :stall)
      adot = new_adot(state_path: path, limits: {adot_probe_timeout_ms: 5000})
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      run_async(adot) do
        ask(adot, addr_of(good))
        wait_for { status(adot, good) == :success }
        ask(adot, addr_of(slow))
        sleep 0.1
      end
      assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 3
      assert_nil status(adot, slow), "a probe cut short records no outcome"
      saved = F::AdotStateStore.new(path: path, max_servers: 10, log: ->(*, **) {}).load
      assert_equal [good.host], saved.map(&:first)
      assert_equal :success, saved.first[1].status

      # A fresh instance reading that file sends DoT-only from the first query.
      @engine = FakeEngine.new
      fresh = new_adot(state_path: path)
      run_async(fresh) { ask(fresh, addr_of(good)) }
      assert_equal 1, good.count(:udp), "only the original probe's Do53"
    end
  end

  # Review finding 2: a probe that ends without yielding (here :no_capacity)
  # must free its slot. It used to leave its finished task in @running, so
  # with one probe slot no probe ever ran again.
  def test_probe_ending_without_yielding_frees_its_slot
    a = stub_server(20)
    b = stub_server(21)
    c = stub_server(22)
    adot = new_adot(limits: {adot_max_sessions: 1, adot_max_concurrent_probes: 1})
    run_async(adot) do |task|
      ask(adot, addr_of(a))
      wait_for { status(adot, a) == :success }
      a.dot_mode = :handshake_only # A's only session stays busy for the read timeout
      busy = task.async { ask(adot, addr_of(a)) }
      sleep 0.05
      ask(adot, addr_of(b)) # B's probe gets :no_capacity
      busy.wait
      ask(adot, addr_of(c))
      wait_for { status(adot, c) == :success }
    end
    assert_equal :success, status(adot, c)
  end

  # Review finding 2: a :no_capacity probe puts itself back on the queue, so
  # dispatch must not keep picking it up within the same call.
  def test_dispatch_stops_when_every_queued_probe_lacks_capacity
    a = stub_server(23)
    others = [24, 25].map { |n| stub_server(n) }
    adot = new_adot(limits: {adot_max_sessions: 1, adot_max_concurrent_probes: 2})
    run_async(adot) do |task|
      ask(adot, addr_of(a))
      wait_for { status(adot, a) == :success }
      a.dot_mode = :handshake_only
      busy = task.async { ask(adot, addr_of(a)) }
      sleep 0.05
      others.each { |o| ask(adot, addr_of(o)) } # both probes: :no_capacity, requeued
      assert_equal 2, adot.stats[:adot_probes_queued]
      busy.wait
      # The foreground query ending frees the session; the requeued probes
      # run without anything else having to happen.
      others.each { |o| wait_for { status(adot, o) == :success } }
    end
    others.each { |o| assert_equal :success, status(adot, o) }
  end

  # Review finding 3: a probe turned away for lack of a session has not tried
  # the server, so it must not record `initiated` (which would damp the
  # server for a day without a single connection attempt).
  def test_probe_without_a_session_does_not_mark_the_server_tried
    a = stub_server(26)
    b = stub_server(27)
    adot = new_adot(limits: {adot_max_sessions: 1})
    run_async(adot) do |task|
      ask(adot, addr_of(a))
      wait_for { status(adot, a) == :success }
      a.dot_mode = :handshake_only
      busy = task.async { ask(adot, addr_of(a)) }
      sleep 0.05
      ask(adot, addr_of(b))
      assert_nil adot.record_for(b.host)&.initiated, "no connection attempted yet"
      assert_equal 0, b.count(:dot_connections)
      busy.wait
      wait_for { status(adot, b) == :success }
    end
    assert_equal :success, status(adot, b)
    assert_equal 1, b.count(:dot_connections)
  end

  def test_addresses_without_a_dot_port_stay_on_do53
    adot = F::Adot.new(engine: @engine, limits: S::LIMITS_V0, state_path: nil, port_for: ->(_) {})
    calls = []
    Async { adot.send_recv(IPAddr.new("192.0.2.1"), packet, :udp) { |t| calls << t } }
    assert_equal [:udp], calls
    assert_equal 0, adot.stats[:adot_probes_queued]
  end
end
