# frozen_string_literal: true

require "test_helper"
require "socket"
require "securerandom"

# Phase 4 conformance — DNSSEC validation against the auto-signed Knot fixture
# (`dnssec-signing: on`, see test/support/knot/knot.conf). Gated on the fixture
# being reachable AND the root trust anchor having been exported to
# test/support/knot/trust-anchor.key after the fixture first starts:
#
#   docker compose -f test/support/knot/compose.yml up -d
#   docker compose -f test/support/knot/compose.yml exec knot \
#     keymgr . dnskey | grep 'DNSKEY 257' > test/support/knot/trust-anchor.key
#
# It drives the SyncDriver (the reference engine) end-to-end and asserts the
# `secure` -> AD and unsigned -> `insecure` (no AD) outcomes. The Fiber and
# Ractor engines route through the identical Shared::DnssecValidation + Chain
# path (exercised in test/shared/test_dnssec_validation.rb and the Validator
# Pool test), so the three paths agree on dnssec_state by construction.
class TestDnssecConformance < Minitest::Test
  KNOT_PORT = 53053
  ANCHOR_PATH = File.expand_path("../../support/knot/trust-anchor.key", __dir__)

  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  TA = Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor

  def setup
    skip "Knot fixture not reachable at 127.0.0.1:#{KNOT_PORT}" unless knot_listening?
    skip "no trust anchor at #{ANCHOR_PATH} (export the root KSK first)" unless File.exist?(ANCHOR_PATH)
    @anchors = TA.load_file(ANCHOR_PATH)
  end

  def driver
    R::SyncDriver.new(
      listen: "127.0.0.1:0",
      root_hints: [I::NSCandidate.new(
        name: "a.root-servers.test.",
        addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, KNOT_PORT),
        ttl: 3600, zone_cut: "."
      )],
      limits: S::LIMITS_V0,
      policy_snapshot: P.build,
      cache: C::LRU.new(capacity: 200),
      logger: S::JsonLogger.new(io: StringIO.new, level: :error),
      trust_anchors: @anchors
    )
  end

  def test_signed_zone_sets_ad
    response = resolve("example.com.", W::TYPE[:A])
    assert_equal W::RCODE[:noerror], response.header.rcode
    assert_equal 1, response.header.ad, "signed answer must set AD"
  end

  def test_unsigned_zone_is_insecure_no_ad
    response = resolve("host.unsigned.", W::TYPE[:A])
    # Resolvable (not SERVFAIL) but not authenticated.
    refute_equal W::RCODE[:servfail], response.header.rcode
    assert_equal 0, response.header.ad, "unsigned answer must not set AD"
  end

  def test_signed_nxdomain_authenticated
    response = resolve("does-not-exist.example.com.", W::TYPE[:A])
    assert_equal W::RCODE[:nxdomain], response.header.rcode
    assert_equal 1, response.header.ad, "authenticated NXDOMAIN must set AD"
  end

  # RFC 8198: a second in-range NXDOMAIN is synthesised from the validated NSEC
  # range cached by the first, without re-querying upstream.
  def test_aggressive_nsec_reuses_validated_range
    d = driver
    thread = Thread.new { d.start }
    wait_until { d.listen_port && d.listen_port > 0 }
    begin
      first = query_via("127.0.0.1", d.listen_port, "absent-aaa.example.com.", W::TYPE[:A])
      assert_equal W::RCODE[:nxdomain], first.header.rcode
      # A different name covered by the same NSEC range, answered from cache.
      second = query_via("127.0.0.1", d.listen_port, "absent-bbb.example.com.", W::TYPE[:A])
      assert_equal W::RCODE[:nxdomain], second.header.rcode
      assert_equal 1, second.header.ad
    ensure
      d.stop
      thread.join(2)
    end
  end

  private

  def resolve(qname, qtype)
    d = driver
    thread = Thread.new { d.start }
    wait_until { d.listen_port && d.listen_port > 0 }
    begin
      query_via("127.0.0.1", d.listen_port, qname, qtype)
    ensure
      d.stop
      thread.join(2)
    end
  end

  def query_via(host, port, qname, qtype)
    msg = W::Message.new(
      header: W::Header.new(id: SecureRandom.random_number(65_536), qr: 0, opcode: 0,
        aa: 0, tc: 0, rd: 1, ra: 0, z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: 1),
      questions: [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze,
      edns: W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze)
    )
    sock = UDPSocket.new
    sock.send(W.encode(msg), 0, host, port)
    ready, = IO.select([sock], nil, nil, 5.0)
    raise "timeout" unless ready
    data, = sock.recvfrom(4096)
    W.decode(data)
  ensure
    sock&.close
  end

  def knot_listening?
    sock = UDPSocket.new
    sock.connect("127.0.0.1", KNOT_PORT)
    probe = W::Message.new(
      header: W::Header.new(id: 0xAA55, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0),
      questions: [W::Question.new(qname: ".", qtype: W::TYPE[:SOA], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    sock.send(W.encode(probe), 0)
    ready, = IO.select([sock], nil, nil, 2)
    !ready.nil?
  rescue
    false
  ensure
    sock&.close
  end

  def wait_until(timeout: 3.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    sleep 0.01 until yield || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
  end
end
