# frozen_string_literal: true

require "test_helper"
require "socket"
require "async"
require "knot_fixture"

# ADoT spec §7.4 — Fiber::Adot against a real authoritative's DoT (the Knot
# fixture, `listen-tls` on 853 published as 53853), so the stub fixture's
# assumptions are checked against an implementation we did not write: no SNI,
# Knot's self-signed certificate accepted, and the probe's connection reused.
# It asks the `unsigned.` zone, so it does not depend on the fixture's DNSSEC
# setup.
# Skipped unless the fixture is up:
#
#   docker compose -f test/support/knot/compose.yml up -d
class TestKnotAdot < Minitest::Test
  include KnotFixture

  KNOT_PORT = 53053
  KNOT_DOT_PORT = 53853

  A = Carbuncle::Resolver::Pure::Adot
  W = Carbuncle::Resolver::Pure::Wire
  S = Carbuncle::Resolver::Shared
  F = Carbuncle::Resolver::Engines::Fiber
  R = Carbuncle::Resolver::Reference

  class FakeEngine
    attr_reader :logs, :observed

    def initialize
      @logs = []
      @observed = Hash.new(0)
    end

    def log(level, name, **payload) = @logs << [level, name, payload]

    def observe_adot(key) = @observed[key] += 1

    def stopped? = true
  end

  def setup
    knot_unavailable "Knot DoT not reachable at 127.0.0.1:#{KNOT_DOT_PORT}" unless listening?(KNOT_DOT_PORT)
  end

  def test_probe_then_dot_only_against_knot
    engine = FakeEngine.new
    adot = F::Adot.new(engine: engine, limits: S::LIMITS_V0, state_path: nil, port_for: ->(_) { KNOT_DOT_PORT })
    addr = R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, KNOT_PORT)
    do53_calls = 0
    answers = []
    Async do |task|
      adot.start(task)
      2.times do |i|
        pkt = W.encode(WireBuilder.query(qname: "host.unsigned.", qtype: W::TYPE[:A], id: 100 + i))
        bytes = adot.send_recv(addr, pkt, :udp) do |_t|
          do53_calls += 1
          udp_exchange(pkt)
        end
        answers << W.decode(bytes)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
        sleep 0.05 until adot.record_for("127.0.0.1")&.status == :success || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      end
    end
    adot.shutdown

    assert_equal :success, adot.record_for("127.0.0.1")&.status, engine.logs.inspect
    assert_equal 1, do53_calls, "the second query went over DoT only"
    assert_equal 1, engine.observed["handshake_ok"], "the probe's connection is reused"
    answers.each do |msg|
      assert(msg.answers.any? { |rr| rr.is_a?(W::RR::A) && rr.addr.to_s == "192.0.2.50" }, msg.inspect)
    end
  end

  private

  def udp_exchange(pkt)
    s = UDPSocket.new
    s.connect("127.0.0.1", KNOT_PORT)
    s.send(pkt, 0)
    s.wait_readable(2) ? s.recv(4096) : nil
  ensure
    s&.close
  end

  def listening?(port)
    TCPSocket.new("127.0.0.1", port).close
    true
  rescue
    false
  end
end
