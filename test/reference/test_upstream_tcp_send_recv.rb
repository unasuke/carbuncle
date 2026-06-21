# frozen_string_literal: true

require "test_helper"
require "socket"

# Unit tests for each driver's upstream `tcp_send_recv` (ADR-042): against a tiny
# TCP server speaking DNS-over-TCP 2-byte length framing, it must return the
# response payload (length prefix stripped) and `nil` on connect/short-read
# failure. The three drivers duplicate the logic with different I/O idioms
# (fiber=Socket.tcp+wait_readable, ractor/reference=TCPSocket+IO.select).
class TestUpstreamTcpSendRecv < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  R = Carbuncle::Resolver::Reference
  FI = Carbuncle::Resolver::Engines::Fiber::Iterator
  RI = Carbuncle::Resolver::Engines::Ractor::Iterator

  # Start a TCP server that reads one framed request, then either replies with
  # `reply` (framed) or — when reply is nil — closes without answering (EOF).
  def with_tcp_server(reply:)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    th = Thread.new do
      conn = server.accept
      len = conn.read(2)
      conn.read(len.unpack1("n")) if len && len.bytesize == 2
      conn.write([reply.bytesize].pack("n") + reply) if reply
      conn.close
    rescue
      nil
    end
    yield addr_port(port)
  ensure
    server&.close
    th&.kill
  end

  def addr_port(port)
    R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, port)
  end

  def sample_response
    W.encode(WireBuilder.response(
      query: WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A]),
      answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("192.0.2.1").freeze)]
    ))
  end

  # bare instances: tcp_send_recv only uses unwrap_addr / clock / IO, not state.
  def fiber_iter = FI.allocate
  def sync_drv = R::SyncDriver.allocate

  def call_driver(driver, addr, packet, timeout_ms)
    case driver
    when :fiber then fiber_iter.send(:tcp_send_recv, addr, packet, timeout_ms)
    when :ractor then RI.tcp_send_recv(addr, packet, timeout_ms)
    when :reference then sync_drv.send(:tcp_send_recv, addr, packet, timeout_ms)
    end
  end

  %i[fiber ractor reference].each do |driver|
    define_method(:"test_#{driver}_returns_framed_payload") do
      resp = sample_response
      with_tcp_server(reply: resp) do |addr|
        out = call_driver(driver, addr, "request-bytes", 2000)
        assert_equal resp, out, "#{driver}: payload must be the DNS message (length prefix stripped)"
        assert_equal W::RCODE[:noerror], W.decode(out).header.rcode
      end
    end

    define_method(:"test_#{driver}_nil_on_eof_without_reply") do
      with_tcp_server(reply: nil) do |addr|
        assert_nil call_driver(driver, addr, "request-bytes", 1000),
          "#{driver}: short-read/EOF must yield nil (-> retry_or_fallback)"
      end
    end

    define_method(:"test_#{driver}_nil_on_connection_refused") do
      # Bind then immediately close to obtain a port with nothing listening.
      s = TCPServer.new("127.0.0.1", 0)
      port = s.addr[1]
      s.close
      assert_nil call_driver(driver, addr_port(port), "request-bytes", 500),
        "#{driver}: connection refused must yield nil"
    end
  end
end
