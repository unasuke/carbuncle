# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_dot_server"

# Phase 5 DoT observability (ADR-044/047). The RactorEngine up-path transport
# (Iterator.tls_send_recv) and down-path handshake (Listener.tls_accept)
# otherwise swallow every TLS failure into a bare nil; these assert they now
# ship structured [:event, level, name, payload] messages to the TelemetryRactor
# so a dead / misconfigured upstream — or a failing inbound handshake — is
# visible in production. Both helpers are plain module functions, so we call
# them directly with a spy receiver Ractor (the pattern from
# test_iterator_events.rb) instead of standing up a whole engine.
class TestRactorDotEvents < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  S = Carbuncle::Resolver::Shared
  E = Carbuncle::Resolver::Engines::Ractor

  def setup
    @fix = TlsFixtures.self_signed(auth_name: "dot.test")
    @stub = nil
    @server = nil
  end

  def teardown
    @stub&.stop
    begin
      @server&.close
    rescue
      nil
    end
  end

  def test_up_handshake_fail_on_dead_upstream
    events = spy_events do |spy|
      assert_nil E::Iterator.tls_send_recv(dead_forwarder, "\x00\x00", 300, spy)
    end
    fail_ev = events.find { |e| e[2] == "iterator.dot_handshake_fail" }
    refute_nil fail_ev, "expected iterator.dot_handshake_fail; saw #{event_names(events).inspect}"
    assert_equal "connect", fail_ev[3][:reason]
    assert_equal "127.0.0.1", fail_ev[3][:forwarder_addr]
  end

  def test_up_handshake_ok_emits_event_with_tls_version
    @stub = StubDotServer.new(fixture: @fix) do |q|
      WireBuilder.response(query: q, aa: 0, rcode: W::RCODE[:nxdomain])
    end
    packet = W.encode(WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A]))
    events = spy_events do |spy|
      refute_nil E::Iterator.tls_send_recv(stub_forwarder(@stub.port), packet, 2000, spy)
    end
    ok_ev = events.find { |e| e[2] == "iterator.dot_handshake_ok" }
    refute_nil ok_ev, "expected iterator.dot_handshake_ok; saw #{event_names(events).inspect}"
    assert_match(/\ATLSv1\./, ok_ev[3][:tls_version])
  end

  def test_down_handshake_fail_on_plaintext_client
    @server = TCPServer.new("127.0.0.1", 0)
    port = @server.addr[1]
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.cert = @fix[:cert]
    ctx.key = @fix[:key]

    events = spy_events do |spy|
      client = Thread.new do
        c = TCPSocket.new("127.0.0.1", port)
        c.write("this is not a tls handshake\n")
        sleep 0.3
        c.close
      end
      raw = @server.accept
      assert_nil E::Listener.tls_accept(raw, ctx, 500, spy, "127.0.0.1")
      client.join
    end
    fail_ev = events.find { |e| e[2] == "listener.dot_handshake_fail" }
    refute_nil fail_ev, "expected listener.dot_handshake_fail; saw #{event_names(events).inspect}"
    assert_equal "127.0.0.1", fail_ev[3][:client_addr]
  end

  private

  def event_names(events) = events.map { |e| e[2] }

  # Run the block with a spy receiver Ractor, then drain its [:event, ...] msgs.
  def spy_events
    spy = ::Ractor.new do
      msgs = []
      loop do
        m = ::Ractor.receive
        break if m == :stop
        msgs << m
      end
      msgs
    end
    yield spy
    sleep 0.05
    spy << :stop
    spy.value.select { |m| m.is_a?(Array) && m.first == :event }
  end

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
