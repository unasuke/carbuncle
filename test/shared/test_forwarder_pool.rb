# frozen_string_literal: true

require "test_helper"

# Phase 5 DoT (ADR-044/046). Shared::ForwarderPool: stateless ordered fail-over.
# Fail-over only on transport failure (send_recv -> nil) or malformed response;
# an upstream that answers (incl. SERVFAIL) is returned as-is.
class TestForwarderPool < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  FP = Carbuncle::Resolver::Shared::ForwarderPool
  F = Carbuncle::Resolver::Pure::Forwarding
  # ForwarderPool only passes the forwarder through to send_recv; a bare Struct
  # keeps this unit test independent of Config::Forwarder.
  Forwarder = Struct.new(:address, keyword_init: true)

  def fwd(address)
    Forwarder.new(address: address)
  end

  def client_query(qname: "example.com.")
    WireBuilder.query(qname: qname, id: 0x1111)
  end

  # Build an upstream reply that matches the packet send_recv was handed.
  def reply_for(packet, rcode: W::RCODE[:noerror], answers: [])
    sent = W.decode(packet)
    W.encode(WireBuilder.response(query: sent, rcode: rcode, answers: answers))
  end

  def test_first_forwarder_success
    cq = client_query
    used = []
    send_recv = lambda do |f, packet|
      used << f.address
      reply_for(packet, answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("192.0.2.1").freeze)])
    end
    msg, f = FP.resolve(forwarders: [fwd("1.1.1.1"), fwd("9.9.9.9")], client_query: cq, dnssec: false, send_recv: send_recv)
    refute_nil msg
    assert_equal "1.1.1.1", f.address
    assert_equal ["1.1.1.1"], used, "second forwarder must not be tried on success"
  end

  def test_failover_on_transport_failure
    cq = client_query
    used = []
    send_recv = lambda do |f, packet|
      used << f.address
      (f.address == "1.1.1.1") ? nil : reply_for(packet) # first dead, second answers
    end
    msg, f = FP.resolve(forwarders: [fwd("1.1.1.1"), fwd("9.9.9.9")], client_query: cq, dnssec: false, send_recv: send_recv)
    refute_nil msg
    assert_equal "9.9.9.9", f.address
    assert_equal ["1.1.1.1", "9.9.9.9"], used
  end

  def test_upstream_servfail_is_valid_no_failover
    cq = client_query
    used = []
    send_recv = lambda do |f, packet|
      used << f.address
      reply_for(packet, rcode: W::RCODE[:servfail])
    end
    msg, _ = FP.resolve(forwarders: [fwd("1.1.1.1"), fwd("9.9.9.9")], client_query: cq, dnssec: false, send_recv: send_recv)
    refute_nil msg
    assert_equal W::RCODE[:servfail], msg.header.rcode, "upstream SERVFAIL is a valid response"
    assert_equal ["1.1.1.1"], used, "must NOT fail over on an answered SERVFAIL"
  end

  def test_malformed_response_fails_over
    cq = client_query
    # First forwarder returns junk bytes (parse_response -> nil), second echoes
    # the packet it was handed (valid).
    send_recv = lambda do |f, packet|
      (f.address == "1.1.1.1") ? "garbage-not-dns" : reply_for(packet)
    end
    msg, f = FP.resolve(forwarders: [fwd("1.1.1.1"), fwd("9.9.9.9")], client_query: cq, dnssec: false, send_recv: send_recv)
    refute_nil msg
    assert_equal "9.9.9.9", f.address
  end

  def test_all_fail_returns_nil
    cq = client_query
    send_recv = ->(_f, _p) {}
    result = FP.resolve(forwarders: [fwd("1.1.1.1"), fwd("9.9.9.9")], client_query: cq, dnssec: false, send_recv: send_recv)
    assert_nil result, "all forwarders down -> nil (caller SERVFAILs, no plaintext fallback)"
  end

  def test_stateless_always_starts_at_first
    cq = client_query
    starts = []
    send_recv = lambda do |f, packet|
      starts << f.address
      reply_for(packet)
    end
    3.times { FP.resolve(forwarders: [fwd("1.1.1.1"), fwd("9.9.9.9")], client_query: cq, dnssec: false, send_recv: send_recv) }
    assert_equal %w[1.1.1.1 1.1.1.1 1.1.1.1], starts, "every query starts at forwarders[0] (stateless)"
  end
end
