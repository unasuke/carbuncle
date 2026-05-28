# frozen_string_literal: true

require "test_helper"
require "socket"
require_relative "support/ractor_runner"

# Phase 2 spec §6.2 / Q20 + plan fluffy-sniffing-candy.md — verify the
# Listener emits the four query.* telemetry events with the documented
# payload shapes and visibility rules.
#
# We use a spy Ractor in place of TelemetryRactor (same pattern as
# test_cache_events.rb) and a tiny per-test dummy Iterator Ractor that
# returns a synthetic ResolveReply. The spy is drained mid-test via the
# `@spy << :stop; @spy.value` pattern; teardown then skips re-stopping it.
class TestListenerEvents < Minitest::Test
  L = Carbuncle::Resolver::Engines::Ractor::Listener
  M = Carbuncle::Resolver::Engines::Ractor::Messages
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative

  def setup
    @runner = RactorRunner.new
    @spy = @runner.register(:spy, build_spy)
  end

  def teardown
    @runner.teardown
  end

  def test_query_received_emitted_at_debug_level
    port = pick_ephemeral_port
    listener_id = "udp-127.0.0.1-#{port}-0"
    iterator = @runner.register(:iterator, build_dummy_iterator(decision: "allow", cache: "miss", rcode: 0))
    listener = @runner.register(:listener, spawn_listener(listener_id, port, iterator, query_log: :blocked_only))
    iterator << [:register_listener, listener_id, listener]
    wait_until { port_open_udp?(port) }

    send_udp_query(port, qname: "x.example.", qtype: W::TYPE[:A], id: 0xAA01)
    sleep 0.2

    events = drain_events
    received = events.find { |e| e[2] == "query.received" }
    refute_nil received, "expected query.received; saw: #{events.map { |e| e[2] }.inspect}"
    payload = received[3]
    assert_equal listener_id, payload[:listener_id]
    assert_equal :udp, payload[:transport]
    assert_equal "127.0.0.1", payload[:client_addr]
    assert_equal W::TYPE[:A], payload[:qtype]
    # debug level
    assert_equal :debug, received[1]
  end

  def test_query_received_includes_qname_only_in_full_log_mode
    port_full = pick_ephemeral_port
    port_blocked = pick_ephemeral_port
    iter_full = @runner.register(:iter_full, build_dummy_iterator(decision: "allow", cache: "miss", rcode: 0))
    iter_blocked = @runner.register(:iter_blocked, build_dummy_iterator(decision: "allow", cache: "miss", rcode: 0))
    id_full = "udp-127.0.0.1-#{port_full}-0"
    id_blocked = "udp-127.0.0.1-#{port_blocked}-0"
    listener_full = @runner.register(:listener_full, spawn_listener(id_full, port_full, iter_full, query_log: :full))
    listener_blocked = @runner.register(:listener_blocked, spawn_listener(id_blocked, port_blocked, iter_blocked, query_log: :blocked_only))
    iter_full << [:register_listener, id_full, listener_full]
    iter_blocked << [:register_listener, id_blocked, listener_blocked]
    wait_until { port_open_udp?(port_full) && port_open_udp?(port_blocked) }

    send_udp_query(port_full, qname: "full.example.", qtype: W::TYPE[:A], id: 0xAA02)
    send_udp_query(port_blocked, qname: "blocked.example.", qtype: W::TYPE[:A], id: 0xAA03)
    sleep 0.2

    events = drain_events
    received_events = events.select { |e| e[2] == "query.received" }
    assert_operator received_events.length, :>=, 2

    full_received = received_events.find { |e| e[3][:listener_id] == id_full }
    blocked_received = received_events.find { |e| e[3][:listener_id] == id_blocked }
    refute_nil full_received
    refute_nil blocked_received
    assert full_received[3].key?(:qname), "full log mode must include qname"
    assert_equal "full.example.", full_received[3][:qname]
    refute blocked_received[3].key?(:qname), "blocked_only listener must NOT include qname in query.received payload"
  end

  def test_query_resolved_emitted_for_allow_decision
    port = pick_ephemeral_port
    listener_id = "udp-127.0.0.1-#{port}-0"
    iterator = @runner.register(:iterator, build_dummy_iterator(decision: "allow", cache: "miss", rcode: 0))
    listener = @runner.register(:listener, spawn_listener(listener_id, port, iterator, query_log: :full))
    iterator << [:register_listener, listener_id, listener]
    wait_until { port_open_udp?(port) }

    send_udp_query(port, qname: "ok.example.", qtype: W::TYPE[:A], id: 0xAA04)
    sleep 0.2

    events = drain_events
    resolved = events.find { |e| e[2] == "query.resolved" }
    refute_nil resolved, "expected query.resolved; saw: #{events.map { |e| e[2] }.inspect}"
    assert_equal :info, resolved[1]
    payload = resolved[3]
    assert_equal "ok.example.", payload[:qname]
    assert_equal W::TYPE[:A], payload[:qtype]
    assert_equal "allow", payload[:decision]
    assert_equal "miss", payload[:cache]
    assert_equal 0, payload[:rcode]
    assert_kind_of Float, payload[:latency_ms]
    assert_operator payload[:latency_ms], :>=, 0.0
  end

  def test_query_resolved_skipped_under_blocked_only
    port = pick_ephemeral_port
    listener_id = "udp-127.0.0.1-#{port}-0"
    iterator = @runner.register(:iterator, build_dummy_iterator(decision: "allow", cache: "miss", rcode: 0))
    listener = @runner.register(:listener, spawn_listener(listener_id, port, iterator, query_log: :blocked_only))
    iterator << [:register_listener, listener_id, listener]
    wait_until { port_open_udp?(port) }

    send_udp_query(port, qname: "ok.example.", qtype: W::TYPE[:A], id: 0xAA05)
    sleep 0.2

    events = drain_events
    resolved = events.find { |e| e[2] == "query.resolved" }
    assert_nil resolved, "query.resolved must NOT be emitted under blocked_only; saw: #{events.map { |e| e[2] }.inspect}"
    # but query.received still fires (the receive event itself is independent of blocked_only skipping resolved)
    received = events.find { |e| e[2] == "query.received" }
    refute_nil received
  end

  def test_query_blocked_emitted_for_block_decision
    port = pick_ephemeral_port
    listener_id = "udp-127.0.0.1-#{port}-0"
    iterator = @runner.register(:iterator, build_dummy_iterator(decision: "block_nxdomain", cache: "miss", rcode: W::RCODE[:nxdomain]))
    listener = @runner.register(:listener, spawn_listener(listener_id, port, iterator, query_log: :blocked_only))
    iterator << [:register_listener, listener_id, listener]
    wait_until { port_open_udp?(port) }

    send_udp_query(port, qname: "ads.example.", qtype: W::TYPE[:A], id: 0xAA06)
    sleep 0.2

    events = drain_events
    blocked = events.find { |e| e[2] == "query.blocked" }
    refute_nil blocked, "expected query.blocked; saw: #{events.map { |e| e[2] }.inspect}"
    assert_equal :info, blocked[1]
    payload = blocked[3]
    assert_equal "ads.example.", payload[:qname]
    assert_equal W::TYPE[:A], payload[:qtype]
    assert_equal "block_nxdomain", payload[:decision]
    assert_equal W::RCODE[:nxdomain], payload[:rcode]
    # spec §6.2: query.blocked payload does NOT include cache or latency_ms
    refute payload.key?(:cache), "query.blocked must NOT include cache"
    refute payload.key?(:latency_ms), "query.blocked must NOT include latency_ms"
  end

  def test_query_rate_limited_emitted
    port = pick_ephemeral_port
    listener_id = "udp-127.0.0.1-#{port}-0"
    iterator = @runner.register(:iterator, build_dummy_iterator(decision: "allow", cache: "miss", rcode: 0))
    # rate_limit_qps=0, rate_limit_burst=0 -> TokenBucket starts with 0 tokens; first consume denies.
    listener = @runner.register(:listener, L.spawn(
      id: listener_id, transport: :udp, host: "127.0.0.1", port: port,
      iterators: [iterator], telemetry: @spy,
      rate_limit_qps: 0, rate_limit_burst: 0,
      query_log: :blocked_only
    ))
    iterator << [:register_listener, listener_id, listener]
    wait_until { port_open_udp?(port) }

    send_udp_query(port, qname: "x.example.", qtype: W::TYPE[:A], id: 0xAA07)
    sleep 0.2

    events = drain_events
    rate_limited = events.find { |e| e[2] == "query.rate_limited" }
    refute_nil rate_limited, "expected query.rate_limited; saw: #{events.map { |e| e[2] }.inspect}"
    assert_equal :info, rate_limited[1]
    payload = rate_limited[3]
    assert_equal "127.0.0.1", payload[:client_addr]
    # spec §9.3.9: qname is intentionally absent for privacy
    refute payload.key?(:qname), "query.rate_limited must NOT include qname"
    # query.received must NOT fire when rate-limit hits (decode happens after rate-limit check)
    assert_nil events.find { |e| e[2] == "query.received" }
  end

  private

  def spawn_listener(id, port, iterator, query_log:)
    L.spawn(
      id: id, transport: :udp, host: "127.0.0.1", port: port,
      iterators: [iterator], telemetry: @spy,
      rate_limit_qps: 100, rate_limit_burst: 100,
      query_log: query_log
    )
  end

  # Test-local stand-in for the Telemetry Ractor: collects every message and
  # returns the buffer via `r.value` when the test drains it.
  def build_spy
    Ractor.new do
      msgs = []
      loop do
        m = Ractor.receive
        break if m == :stop
        msgs << m
      end
      msgs
    end
  end

  # Dummy Iterator: replays a fixed (decision, cache, rcode) on every
  # ResolveRequest. The response_bytes are a real Wire-encoded "no answer"
  # message synthesized from the incoming query so the client-side
  # UDPSocket sees something decodable (not strictly required by the
  # assertions, but keeps the smoke path realistic).
  def build_dummy_iterator(decision:, cache:, rcode:)
    Ractor.new(decision, cache, rcode) do |dec, c, rc|
      listener_pool = {}
      loop do
        msg = ::Ractor.receive
        break if msg == :stop
        case msg
        when Carbuncle::Resolver::Engines::Ractor::Messages::ResolveRequest
          l = listener_pool[msg.listener_id]
          next unless l
          noerror = Carbuncle::Resolver::Pure::Iterative.fail_response_for_query(msg.query, :noerror)
          bytes = Carbuncle::Resolver::Pure::Wire.encode(noerror)
          l << Carbuncle::Resolver::Engines::Ractor::Messages::ResolveReply.new(
            listener_id: msg.listener_id,
            correlation_id: msg.correlation_id,
            response_bytes: bytes,
            decision: dec,
            cache: c,
            dnssec_state: nil,
            upstream: nil,
            rcode: rc
          )
        when Array
          case msg.first
          when :register_listener
            _, lid, lr = msg
            listener_pool[lid] = lr
          end
        end
      end
    end
  end

  def drain_events
    sleep 0.1
    @spy << :stop
    msgs = @spy.value
    @runner.instance_variable_get(:@ractors).reject! { |(name, _)| name == :spy }
    msgs.select { |m| m.is_a?(Array) && m.first == :event }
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

  def send_udp_query(port, qname:, qtype:, id:)
    query = WireBuilder.query(qname: qname, qtype: qtype, id: id)
    s = UDPSocket.new
    s.send(W.encode(query), 0, "127.0.0.1", port)
    # Receive (best-effort, don't fail tests on no response — only events matter)
    IO.select([s], nil, nil, 1.0)
    begin
      s.recvfrom_nonblock(4096)
    rescue IO::WaitReadable
      nil
    end
  ensure
    s&.close
  end
end
