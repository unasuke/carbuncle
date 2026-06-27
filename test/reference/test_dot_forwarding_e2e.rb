# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_dot_server"

# Phase 5 DoT (ADR-044). Reference driver forwarding mode against a stub DoT
# upstream: resolve over TLS, relay the answer, cache it, and fail closed
# (SERVFAIL, no plaintext fallback) when all upstreams are down.
class TestDotForwardingE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  R = Carbuncle::Resolver::Reference
  S = Carbuncle::Resolver::Shared

  EXAMPLE_IP = "192.0.2.1"

  def setup
    @fix = TlsFixtures.self_signed(auth_name: "dot.test")
    @stub = StubDotServer.new(fixture: @fix) do |query|
      q = query.questions.first
      if q.qname.downcase == "example.com." && q.qtype == W::TYPE[:A]
        WireBuilder.response(query: query, aa: 0,
          answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new(EXAMPLE_IP).freeze)])
      else
        WireBuilder.response(query: query, aa: 0, rcode: W::RCODE[:nxdomain])
      end
    end
  end

  def teardown
    @stub&.stop
  end

  def driver(forwarders:)
    R::SyncDriver.new(
      listen: "127.0.0.1:0", root_hints: [], limits: S::LIMITS_V0,
      policy_snapshot: P.load(sources: [], allowlist: nil, block_mode: :nxdomain),
      cache: C::LRU.new(capacity: 1000),
      logger: S::JsonLogger.new(level: :error, component: "test"),
      upstream: S::Config::Upstream.new(mode: :forwarding, forwarders: forwarders.freeze)
    )
  end

  def pin_forwarder(port)
    S::Config::Forwarder.new(address: "127.0.0.1", port: port, auth_name: nil,
      spki_pins: [@fix[:spki_pin]].freeze, profile: :strict, ca_file: nil)
  end

  def query(qname, qtype: W::TYPE[:A])
    WireBuilder.query(qname: qname, qtype: qtype, id: 0x4242)
  end

  def test_forwards_and_returns_answer
    d = driver(forwarders: [pin_forwarder(@stub.port)])
    resp = d.resolve(query("example.com."))
    assert_equal W::RCODE[:noerror], resp.header.rcode
    assert_equal 0x4242, resp.header.id, "client TXID preserved"
    assert_equal 1, resp.header.ra, "RA set"
    a = resp.answers.find { |rr| rr.is_a?(W::RR::A) }
    assert_equal EXAMPLE_IP, a.addr.to_s
  end

  def test_relays_nxdomain
    d = driver(forwarders: [pin_forwarder(@stub.port)])
    resp = d.resolve(query("nope.example.com."))
    assert_equal W::RCODE[:nxdomain], resp.header.rcode
  end

  def test_second_query_served_from_cache
    d = driver(forwarders: [pin_forwarder(@stub.port)])
    d.resolve(query("example.com."))
    first_count = @stub.queries.size
    resp = d.resolve(query("example.com."))
    assert_equal EXAMPLE_IP, resp.answers.find { |rr| rr.is_a?(W::RR::A) }.addr.to_s
    assert_equal first_count, @stub.queries.size, "second identical query must be served from cache (no new upstream query)"
  end

  def test_all_upstreams_down_servfail
    # Bind+close to get a dead port.
    s = TCPServer.new("127.0.0.1", 0)
    dead = s.addr[1]
    s.close
    d = driver(forwarders: [pin_forwarder(dead)])
    resp = d.resolve(query("example.com."))
    assert_equal W::RCODE[:servfail], resp.header.rcode, "all upstreams down -> SERVFAIL (no plaintext fallback)"
  end

  def test_failover_to_second_forwarder
    s = TCPServer.new("127.0.0.1", 0)
    dead = s.addr[1]
    s.close
    d = driver(forwarders: [pin_forwarder(dead), pin_forwarder(@stub.port)])
    resp = d.resolve(query("example.com."))
    assert_equal W::RCODE[:noerror], resp.header.rcode
    assert_equal EXAMPLE_IP, resp.answers.find { |rr| rr.is_a?(W::RR::A) }.addr.to_s
  end

  def test_wrong_pin_rejected_servfail
    wrong = TlsFixtures.self_signed(auth_name: "other.test")
    fwd = S::Config::Forwarder.new(address: "127.0.0.1", port: @stub.port, auth_name: nil,
      spki_pins: [wrong[:spki_pin]].freeze, profile: :strict, ca_file: nil)
    d = driver(forwarders: [fwd])
    resp = d.resolve(query("example.com."))
    assert_equal W::RCODE[:servfail], resp.header.rcode, "pin mismatch -> forwarder fails -> SERVFAIL"
  end
end
