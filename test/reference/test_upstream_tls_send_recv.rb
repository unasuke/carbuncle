# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_dot_server"
require "async"
require "socket"

# Phase 5 DoT (ADR-045). Each driver's upstream `tls_send_recv` against a stub
# DoT server: returns the framed response payload on success, nil on connection
# refused / pin mismatch. The Reference and Ractor variants are standalone
# module/instance methods; the Fiber variant runs its pooled transport inside an
# Async reactor with a minimal engine stub.
class TestUpstreamTlsSendRecv < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  R = Carbuncle::Resolver::Reference
  RI = Carbuncle::Resolver::Engines::Ractor::Iterator
  FI = Carbuncle::Resolver::Engines::Fiber::Iterator
  S = Carbuncle::Resolver::Shared

  # The Fiber transport now emits iterator.dot_handshake_* via @engine.log
  # (Phase 5 DoT observability), so the stub must answer #log; a no-op is
  # enough since this test asserts on the returned bytes, not the events.
  EngineStub = Struct.new(:limits) do
    def log(*, **) = nil

    # ADR-051 layer-2 counter hook; no-op here (this test asserts on bytes).
    def observe_dot(*) = nil
  end

  def setup
    @fix = TlsFixtures.self_signed(auth_name: "dot.test")
    @stub = StubDotServer.new(fixture: @fix) do |query|
      WireBuilder.response(query: query, aa: 0,
        answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("192.0.2.1").freeze)])
    end
  end

  def teardown
    @stub&.stop
  end

  def forwarder(port, pin: @fix[:spki_pin])
    S::Config::Forwarder.new(address: "127.0.0.1", port: port, auth_name: nil,
      spki_pins: [pin].freeze, profile: :strict, ca_file: nil)
  end

  def sample_query
    W.encode(WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A], id: 0x1234))
  end

  def call_reference(fwd, packet)
    R::SyncDriver.allocate.send(:tls_send_recv, fwd, packet, 2000)
  end

  def call_ractor(fwd, packet)
    RI.tls_send_recv(fwd, packet, 2000)
  end

  def call_fiber(fwd, packet)
    out = nil
    Async do
      iter = FI.new(engine: EngineStub.new(S::LIMITS_V0))
      out = iter.send(:tls_send_recv, fwd, packet, 2000)
    end
    out
  end

  %i[reference ractor fiber].each do |driver|
    define_method(:"test_#{driver}_returns_framed_payload") do
      out = send(:"call_#{driver}", forwarder(@stub.port), sample_query)
      refute_nil out, "#{driver}: expected framed payload"
      assert_equal W::RCODE[:noerror], W.decode(out).header.rcode
      assert_equal "192.0.2.1", W.decode(out).answers.find { |rr| rr.is_a?(W::RR::A) }.addr.to_s
    end

    define_method(:"test_#{driver}_nil_on_connection_refused") do
      s = TCPServer.new("127.0.0.1", 0)
      dead = s.addr[1]
      s.close
      assert_nil send(:"call_#{driver}", forwarder(dead), sample_query), "#{driver}: refused -> nil"
    end

    define_method(:"test_#{driver}_nil_on_pin_mismatch") do
      wrong = TlsFixtures.self_signed(auth_name: "other.test")
      assert_nil send(:"call_#{driver}", forwarder(@stub.port, pin: wrong[:spki_pin]), sample_query),
        "#{driver}: SPKI pin mismatch -> nil"
    end
  end
end
