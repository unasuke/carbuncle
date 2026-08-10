# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_dot_server"
require "async"

# Phase 5 DoT observability (ADR-044/047). FiberEngine up-path counterpart to
# test_dot_events.rb (Ractor): the pooled DoT transport (Iterator#tls_send_recv
# → #dot_open) must emit iterator.dot_handshake_ok/fail through @engine.log
# instead of silently returning nil. A tiny fake engine records log calls; the
# transport runs under a real Async reactor (dot_open yields cooperatively).
class TestFiberDotEvents < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber

  # Minimal engine double: the transport only touches #limits, #forwarders,
  # #query_log, #log and #observe_dot.
  class FakeEngine
    attr_reader :logs, :observed, :limits, :forwarders

    def initialize(limits, forwarders)
      @limits = limits
      @forwarders = forwarders
      @logs = []
      @observed = []
    end

    def log(level, name, **payload)
      @logs << [level, name, payload]
    end

    # ADR-051: the layer-2 counter is fed separately from the JSON event so it
    # is unaffected by logging.level.
    def observe_dot(key)
      @observed << key
    end

    def query_log = :blocked_only
  end

  def setup
    @fix = TlsFixtures.self_signed(auth_name: "dot.test")
    @stub = nil
  end

  def teardown
    @stub&.stop
  end

  def test_up_handshake_fail_on_dead_upstream
    fwd = dead_forwarder
    engine = FakeEngine.new(S::LIMITS_V0, [fwd])
    iter = F::Iterator.new(engine: engine)
    result = :unset
    Async { result = iter.send(:tls_send_recv, fwd, "\x00\x00", 300) }
    assert_nil result
    fail_log = engine.logs.find { |l| l[1] == "iterator.dot_handshake_fail" }
    refute_nil fail_log, "expected iterator.dot_handshake_fail; saw #{engine.logs.map { |l| l[1] }.inspect}"
    assert_equal "connect", fail_log[2][:reason]
    assert_includes engine.observed, "iterator_handshake_fail", "layer-2 counter moves too"
  end

  def test_up_handshake_ok_emits_event_with_tls_version
    @stub = StubDotServer.new(fixture: @fix) do |q|
      WireBuilder.response(query: q, aa: 0, rcode: W::RCODE[:nxdomain])
    end
    fwd = stub_forwarder(@stub.port)
    engine = FakeEngine.new(S::LIMITS_V0, [fwd])
    iter = F::Iterator.new(engine: engine)
    packet = W.encode(WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A]))
    result = :unset
    Async { result = iter.send(:tls_send_recv, fwd, packet, 2000) }
    refute_nil result
    ok_log = engine.logs.find { |l| l[1] == "iterator.dot_handshake_ok" }
    refute_nil ok_log, "expected iterator.dot_handshake_ok; saw #{engine.logs.map { |l| l[1] }.inspect}"
    assert_match(/\ATLSv1\./, ok_log[2][:tls_version])
    assert_includes engine.observed, "iterator_handshake_ok", "layer-2 counter moves too"
  end

  private

  def dead_forwarder
    s = TCPServer.new("127.0.0.1", 0)
    port = s.addr[1]
    s.close
    S::Config::Forwarder.new(address: "127.0.0.1", port: port, auth_name: "dot.test",
      spki_pins: [].freeze, profile: :strict, ca_file: nil)
  end

  def stub_forwarder(port)
    S::Config::Forwarder.new(address: "127.0.0.1", port: port, auth_name: nil,
      spki_pins: [@fix[:spki_pin]].freeze, profile: :strict, ca_file: nil)
  end
end
