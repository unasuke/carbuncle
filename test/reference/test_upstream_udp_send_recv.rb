# frozen_string_literal: true

require "test_helper"
require "socket"

# Unit tests for each driver's upstream `udp_send_recv` (ADR-059): the socket
# is connected to the NS, so a datagram from any other (address, port) is
# dropped by the kernel instead of being handed to apply_response. An
# unconnected socket would return whichever datagram arrived first.
class TestUpstreamUdpSendRecv < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  R = Carbuncle::Resolver::Reference
  FI = Carbuncle::Resolver::Engines::Fiber::Iterator
  RI = Carbuncle::Resolver::Engines::Ractor::Iterator

  # Start a UDP "NS" that reads one query, then sends `spoof` from a second
  # socket (same IP, different port) before sending `reply` from itself. Either
  # may be nil to skip it.
  def with_udp_server(reply:, spoof: nil)
    ns = UDPSocket.new
    ns.bind("127.0.0.1", 0)
    attacker = UDPSocket.new
    attacker.bind("127.0.0.1", 0)
    th = Thread.new do
      _, from = ns.recvfrom(4096)
      client_ip, client_port = from[3], from[1]
      attacker.send(spoof, 0, client_ip, client_port) if spoof
      ns.send(reply, 0, client_ip, client_port) if reply
    rescue
      nil
    end
    yield addr_port(ns.addr[1])
  ensure
    th&.join(1)
    th&.kill
    ns&.close
    attacker&.close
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

  # bare instances: udp_send_recv only uses unwrap_addr / IO, not state.
  def fiber_iter = FI.allocate
  def sync_drv = R::SyncDriver.allocate

  def call_driver(driver, addr, packet, timeout_ms)
    case driver
    when :fiber then fiber_iter.send(:udp_send_recv, addr, packet, timeout_ms)
    when :ractor then RI.udp_send_recv(addr, packet, timeout_ms)
    when :reference then sync_drv.send(:udp_send_recv, addr, packet, timeout_ms)
    end
  end

  def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  %i[fiber ractor reference].each do |driver|
    define_method(:"test_#{driver}_returns_reply_from_queried_ns") do
      resp = sample_response
      with_udp_server(reply: resp) do |addr|
        assert_equal resp, call_driver(driver, addr, "request-bytes", 2000)
      end
    end

    define_method(:"test_#{driver}_drops_datagram_from_other_source") do
      resp = sample_response
      with_udp_server(reply: resp, spoof: "spoofed-bytes") do |addr|
        assert_equal resp, call_driver(driver, addr, "request-bytes", 2000),
          "#{driver}: a datagram from another port must not be returned"
      end
    end

    define_method(:"test_#{driver}_nil_when_only_other_source_replies") do
      with_udp_server(reply: nil, spoof: "spoofed-bytes") do |addr|
        assert_nil call_driver(driver, addr, "request-bytes", 300),
          "#{driver}: only the spoofed datagram arrived, so this must time out"
      end
    end

    define_method(:"test_#{driver}_nil_fast_on_port_unreachable") do
      # Bind then close to obtain a port with nothing listening. A connected
      # socket surfaces the ICMP port-unreachable as ECONNREFUSED instead of
      # waiting out the whole timeout.
      s = UDPSocket.new
      s.bind("127.0.0.1", 0)
      port = s.addr[1]
      s.close
      started = monotonic
      assert_nil call_driver(driver, addr_port(port), "request-bytes", 3000)
      assert_operator monotonic - started, :<, 1.0,
        "#{driver}: port unreachable must not wait for the 3s timeout"
    end
  end
end
