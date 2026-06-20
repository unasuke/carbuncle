# frozen_string_literal: true

require "test_helper"
require "dnssec_signer"
require "timeout"

# RFC 8198 end-to-end at the driver level: once a securely-validated denial is
# in the aggressive cache, a later in-range query is answered locally WITHOUT
# going upstream. We prove "no upstream" by pointing root hints at an
# unreachable address — if resolve() tried to query, it would SERVFAIL/timeout;
# instead it returns the synthesised NXDOMAIN immediately.
class TestAggressiveNsecE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference

  def setup
    @zone = DnssecSigner::Zone.new("example.")
    anchors = Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor::Anchors.new(
      by_zone: {"." => {dnskeys: [@zone.ksk_dnskey].freeze, ds: [].freeze}}.freeze
    )
    @driver = R::SyncDriver.new(
      listen: "127.0.0.1:0",
      # Unreachable upstream: TEST-NET-1, discard port. A real upstream query
      # would time out; aggressive synthesis must avoid it entirely.
      root_hints: [I::NSCandidate.new(name: "a.root.",
        addr: R::CLI::AddrPort.new(IPAddr.new("192.0.2.1").freeze, 9), ttl: 3600, zone_cut: ".")],
      limits: S::LIMITS_V0,
      policy_snapshot: P.build,
      cache: C::LRU.new(capacity: 100),
      logger: S::JsonLogger.new(io: StringIO.new, level: :error),
      trust_anchors: anchors
    )
    seed_denial
  end

  # Pre-seed the aggressive cache with a validated NXDOMAIN range for example.
  def seed_denial
    soa = W::RR::SOA.new(name: "example.", ttl: 300, mname: "ns.example.", rname: "a.example.",
      serial: 1, refresh: 3600, retry: 600, expire: 1_209_600, minimum: 300)
    apex = D::NSEC.new(name: "example.", ttl: 3600, next_domain: "a.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS], W::TYPE[:RRSIG], W::TYPE[:NSEC], W::TYPE[:DNSKEY]].freeze)
    cover = D::NSEC.new(name: "a.example.", ttl: 3600, next_domain: "z.example.",
      types: [W::TYPE[:A], W::TYPE[:RRSIG], W::TYPE[:NSEC]].freeze)
    @driver.aggressive.insert(zone: "example.", expires_at: monotonic + 300,
      nsec: [apex, cover], soa: soa)
  end

  def query(qname, qtype: W::TYPE[:A], do_flag: true)
    edns = do_flag ? W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze) : nil
    W::Message.new(
      header: W::Header.new(id: 1, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0),
      questions: [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end

  def test_in_range_name_synthesized_without_upstream
    # b.example. is covered by a.->z. with the apex wildcard proof -> NXDOMAIN,
    # answered from cache (no upstream query to the unreachable root).
    response = Timeout.timeout(2) { @driver.resolve(query("b.example.")) }
    assert_equal W::RCODE[:nxdomain], response.header.rcode
    assert_equal 1, response.header.ad, "synthesised secure denial sets AD"
  end

  def test_out_of_range_name_would_go_upstream
    # zzz.example. is NOT covered by the cached range, so synthesis declines and
    # the driver falls back to a real query — which times out against the
    # unreachable upstream and yields SERVFAIL. This confirms synthesis is
    # range-checked, not blanket.
    response = Timeout.timeout(5) { @driver.resolve(query("zzz.example.")) }
    assert_equal W::RCODE[:servfail], response.header.rcode
  end

  def monotonic
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
