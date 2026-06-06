# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require_relative "support/ractor_runner"

# Phase 2 spec §6.2 / Q20 — verify Iterator emits iterator.upstream_query
# (debug) on each :query_ns. The spy receiver Ractor pattern from
# test_cache_events.rb is reused for telemetry; a real CacheRactor (no
# telemetry of its own) serves cache_lookup; StubAuthoritative serves the
# upstream NS. The main Ractor is registered as the dummy Listener so we can
# synchronise on the ResolveReply before draining the spy.
#
# Payload shape mirrors Phase 2 spec §6.2 table.
class TestIteratorEvents < Minitest::Test
  E = Carbuncle::Resolver::Engines::Ractor
  I = Carbuncle::Resolver::Pure::Iterative
  P = Carbuncle::Resolver::Pure::Policy
  W = Carbuncle::Resolver::Pure::Wire
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference

  def setup
    @runner = RactorRunner.new
    @spy = @runner.register(:spy, build_spy)

    soa_example = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    soa_test = W::RR::SOA.new(
      name: "test.", ttl: 3600, mname: "ns.test.", rname: "admin.test.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    @stub = StubAuthoritative.new(zones: [
      StubAuthoritative::Zone.new(
        name: "example.com.",
        records: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)],
        soa: soa_example,
        referrals: {}
      ),
      StubAuthoritative::Zone.new(
        name: "test.",
        records: [W::RR::A.new(name: "test.", ttl: 60, addr: IPAddr.new("198.51.100.10").freeze)],
        soa: soa_test,
        referrals: {}
      )
    ])
    @stub.start
  end

  def teardown
    @runner.teardown
    @stub.stop
  end

  def test_upstream_query_intermediate_stage_payload
    iter = spawn_iterator(root_hints: hints_for_zone("example.com."))
    reply = resolve(iter, "example.com.", W::TYPE[:A], "c-1")
    refute_nil reply

    events = drain_iter_events
    matches = events.select { |e| e[2] == "iterator.upstream_query" }
    refute_empty matches, "expected an iterator.upstream_query; saw: #{events.map { |e| e[2] }.inspect}"

    # The first upstream query is the QMIN intermediate "com." NS. Against this
    # minimal single-zone stub the server NXDOMAINs "com.", so the resolver then
    # falls back to a full-qname query (RFC 9156 §2.4.1, awsdns ENT workaround);
    # we only assert the intermediate-stage payload here.
    payload = matches.first[3]
    assert_equal "127.0.0.1", payload[:ns_addr]
    assert_equal "com.", payload[:qname_intermediate]
    assert_equal W::TYPE[:NS], payload[:qtype]
    assert_equal 0, payload[:depth]
    assert_equal S::LIMITS_V0.sidequery_budget, payload[:sidequery_budget_remaining]
  end

  def test_upstream_query_final_stage_payload_on_success
    iter = spawn_iterator(root_hints: hints_for_zone("test."))
    reply = resolve(iter, "test.", W::TYPE[:A], "c-2")
    refute_nil reply
    assert_equal W::RCODE[:noerror], reply.rcode
    response = W.decode(reply.response_bytes)
    assert response.answers.any? { |rr| rr.is_a?(W::RR::A) },
      "expected an A answer for test."

    events = drain_iter_events
    matches = events.select { |e| e[2] == "iterator.upstream_query" }
    assert_equal 1, matches.length
    payload = matches.first[3]
    assert_equal "127.0.0.1", payload[:ns_addr]
    assert_equal "test.", payload[:qname_intermediate]
    assert_equal W::TYPE[:A], payload[:qtype]
    assert_equal 0, payload[:depth]
    assert_equal S::LIMITS_V0.sidequery_budget, payload[:sidequery_budget_remaining]
  end

  def test_upstream_query_budget_decrements_on_ns_retry
    limits = S::LIMITS_V0.with(upstream_timeout_ms: 200)
    dead = I::NSCandidate.new(
      name: "ns-dead.test.",
      addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.2").freeze, 65535),
      ttl: 3600, zone_cut: "."
    )
    live = I::NSCandidate.new(
      name: "ns-live.test.",
      addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, @stub.ports["example.com."][:udp]),
      ttl: 3600, zone_cut: "."
    )
    iter = spawn_iterator(root_hints: [dead, live].freeze, limits: limits)
    resolve(iter, "example.com.", W::TYPE[:A], "c-3")

    events = drain_iter_events
    matches = events.select { |e| e[2] == "iterator.upstream_query" }
    assert_operator matches.length, :>=, 2,
      "expected >= 2 upstream_query events; got #{matches.length}"

    first_two = matches.first(2).map { |e| e[3] }
    assert_equal ["127.0.0.2", "127.0.0.1"], first_two.map { |p| p[:ns_addr] }
    assert_equal [S::LIMITS_V0.sidequery_budget, S::LIMITS_V0.sidequery_budget - 1],
      first_two.map { |p| p[:sidequery_budget_remaining] }
    assert_equal [0, 0], first_two.map { |p| p[:depth] }
  end

  def test_no_telemetry_does_not_crash
    iter = spawn_iterator(root_hints: hints_for_zone("test."), telemetry: nil)
    reply = resolve(iter, "test.", W::TYPE[:A], "c-4")
    refute_nil reply
    assert_equal W::RCODE[:noerror], reply.rcode
  end

  private

  # Spy receiver Ractor; returns its accumulated message array via `.value`
  # once `:stop` arrives.
  def build_spy
    ::Ractor.new do
      msgs = []
      loop do
        m = ::Ractor.receive
        break if m == :stop
        msgs << m
      end
      msgs
    end
  end

  def hints_for_zone(zone_name)
    port = @stub.ports[zone_name][:udp]
    [I::NSCandidate.new(
      name: "ns.#{zone_name}",
      addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, port),
      ttl: 3600, zone_cut: "."
    )].freeze
  end

  def spawn_iterator(root_hints:, limits: S::LIMITS_V0, telemetry: @spy)
    cache = @runner.register(:cache, E::CacheRactor.spawn(capacity: 100))
    iter = E::Iterator.spawn(
      id: "test-iter",
      limits: limits,
      root_hints: root_hints,
      cache: cache,
      fetch_limiter: nil,
      telemetry: telemetry,
      initial_snapshot: P.build
    )
    @runner.register(:iterator, iter)
  end

  def resolve(iter, qname, qtype, correlation_id)
    lid = "lid-#{correlation_id}"
    iter << [:register_listener, lid, ::Ractor.current]
    query = WireBuilder.query(qname: qname, qtype: qtype)
    iter << E::Messages::ResolveRequest.new(
      query: query,
      listener_id: lid,
      correlation_id: correlation_id
    )
    ::Ractor.receive
  end

  # Same drain trick as test_cache_events.rb: stop the spy, read .value,
  # and remove it from the runner so teardown does not double-stop.
  def drain_iter_events
    sleep 0.05
    @spy << :stop
    msgs = @spy.value
    @runner.instance_variable_get(:@ractors).reject! { |(name, _)| name == :spy }
    msgs.select { |m| m.is_a?(Array) && m.first == :event }
  end
end
