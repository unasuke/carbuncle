# frozen_string_literal: true

require "test_helper"
require "socket"
require "securerandom"
require "knot_fixture"

# Phase 1.5 spec §6.3 — Conformance test against the Knot DNS docker fixture
# at 127.0.0.1:53053. The fixture must be running before this test starts
# (`docker compose -f test/support/knot/compose.yml up -d`).
#
# The test asserts that a basic recursive resolve via SyncDriver returns
# NOERROR for example.com A whose A record (192.0.2.10) is hosted by the
# Knot zone. This validates that the resolver can talk to a real authoritative
# DNS server end-to-end.
class TestKnotConformance < Minitest::Test
  include KnotFixture

  KNOT_PORT = 53053

  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference

  def setup
    knot_unavailable "Knot fixture not reachable at 127.0.0.1:#{KNOT_PORT}" unless knot_listening?
  end

  def test_resolve_example_com_via_knot
    snapshot = P.build
    cache = C::LRU.new(capacity: 100)
    logger = S::JsonLogger.new(io: StringIO.new, level: :error)
    driver = R::SyncDriver.new(
      listen: "127.0.0.1:0",
      root_hints: [I::NSCandidate.new(
        name: "a.root-servers.test.",
        addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, KNOT_PORT),
        ttl: 3600, zone_cut: "."
      )],
      limits: S::LIMITS_V0,
      policy_snapshot: snapshot,
      cache: cache,
      logger: logger
    )
    thread = Thread.new { driver.start }
    wait_until { driver.listen_port && driver.listen_port > 0 }

    response = query_via("127.0.0.1", driver.listen_port, "example.com.", W::TYPE[:A])
    assert_equal W::RCODE[:noerror], response.header.rcode
    assert(
      response.answers.any? { |rr| rr.is_a?(W::RR::A) && rr.addr.to_s == "192.0.2.10" },
      "expected example.com A 192.0.2.10, got: #{response.answers.map(&:inspect)}"
    )
  ensure
    driver&.stop
    begin
      thread&.join(3)
    rescue
      nil
    end
  end

  private

  def knot_listening?
    s = UDPSocket.new
    s.connect("127.0.0.1", KNOT_PORT)
    msg = W::Message.new(
      header: W::Header.new(
        id: 0xAA55, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
      ),
      questions: [W::Question.new(qname: ".", qtype: W::TYPE[:SOA], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    s.send(W.encode(msg), 0)
    ready, = IO.select([s], nil, nil, 2)
    return false unless ready
    data, = s.recvfrom(4096)
    decoded = W.decode(data)
    decoded.header.id == 0xAA55
  rescue
    false
  ensure
    s&.close
  end

  def wait_until(timeout: 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "wait_until timed out" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end

  def query_via(host, port, qname, qtype)
    s = UDPSocket.new
    msg = W::Message.new(
      header: W::Header.new(
        id: SecureRandom.random_number(0xFFFF), qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
      ),
      questions: [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    s.send(W.encode(msg), 0, host, port)
    ready, = IO.select([s], nil, nil, 8)
    raise "no response" unless ready
    data, = s.recvfrom(4096)
    W.decode(data)
  ensure
    s&.close
  end
end
