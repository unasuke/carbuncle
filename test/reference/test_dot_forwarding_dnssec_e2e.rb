# frozen_string_literal: true

require "test_helper"
require "tls_fixtures"
require "stub_dot_server"
require "dnssec_signer"

# Phase 5 DoT (ADR-048). Forwarding mode keeps LOCAL DNSSEC validation: query
# upstream with DO=1/CD=1, receive RRSIGs, validate against the trust anchor,
# fail closed (SERVFAIL) on bogus. The stub DoT upstream acts like a validating
# recursive resolver, answering A / DNSKEY / DS lookups with signed records
# (DS/DNSKEY sub-resolutions are themselves forwarded — ADR-048).
class TestDotForwardingDnssecE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  R = Carbuncle::Resolver::Reference
  S = Carbuncle::Resolver::Shared
  DNS = Carbuncle::Resolver::Pure::DNSSEC

  SIGNED_IP = "203.0.113.77"

  def setup
    @fix = TlsFixtures.self_signed(auth_name: "dot.test")
    now = Process.clock_gettime(Process::CLOCK_REALTIME).to_i
    @root = DnssecSigner::Zone.new(".", now: now)
    @example = DnssecSigner::Zone.new("example.", now: now)
    build_signed_map
  end

  def teardown
    @stub&.stop
  end

  def build_signed_map(tamper: false)
    a = W::RR::A.new(name: "signed.example.", ttl: 60, addr: IPAddr.new(SIGNED_IP).freeze)
    a_rrsig = @example.zsk_sign(W::TYPE[:A], [a])
    a_rrsig = D::RRSIG.new(**a_rrsig.to_h.merge(signature: "\x00tampered".b)) if tamper

    ds = @example.ds
    ds_rrsig = @root.zsk_sign(W::TYPE[:DS], [ds])

    @map = {
      ["signed.example.", W::TYPE[:A]] => [a, a_rrsig],
      ["example.", W::TYPE[:DNSKEY]] => @example.dnskeys + [@example.dnskey_rrset.rrsigs.first],
      ["example.", W::TYPE[:DS]] => [ds, ds_rrsig],
      [".", W::TYPE[:DNSKEY]] => @root.dnskeys + [@root.dnskey_rrset.rrsigs.first]
    }
  end

  def start_stub
    @stub = StubDotServer.new(fixture: @fix) do |query|
      q = query.questions.first
      records = @map[[q.qname.downcase, q.qtype]]
      if records
        WireBuilder.response(query: query, aa: 0, answers: records)
      else
        WireBuilder.response(query: query, aa: 0, rcode: W::RCODE[:nxdomain])
      end
    end
  end

  def driver
    anchors = DNS::TrustAnchor::Anchors.new(
      by_zone: {"." => {dnskeys: [@root.ksk_dnskey].freeze, ds: [].freeze}}.freeze
    )
    R::SyncDriver.new(
      listen: "127.0.0.1:0", root_hints: [], limits: S::LIMITS_V0,
      policy_snapshot: P.load(sources: [], allowlist: nil, block_mode: :nxdomain),
      cache: C::LRU.new(capacity: 100),
      logger: S::JsonLogger.new(level: :error, component: "test"),
      trust_anchors: anchors,
      upstream: S::Config::Upstream.new(mode: :forwarding, forwarders: [
        S::Config::Forwarder.new(address: "127.0.0.1", port: @stub.port, auth_name: nil,
          spki_pins: [@fix[:spki_pin]].freeze, profile: :strict, ca_file: nil)
      ].freeze)
    )
  end

  def query(qname, do_flag: true)
    edns = do_flag ? W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze) : nil
    W::Message.new(
      header: W::Header.new(id: 7, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0),
      questions: [W::Question.new(qname: qname, qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end

  def test_secure_forwarded_answer_sets_ad
    start_stub
    resp = driver.resolve(query("signed.example.", do_flag: true))
    assert_equal W::RCODE[:noerror], resp.header.rcode
    assert_equal SIGNED_IP, resp.answers.find { |rr| rr.is_a?(W::RR::A) }.addr.to_s
    assert_equal 1, resp.header.ad, "secure forwarded answer must set AD=1"
    assert(resp.answers.any? { |rr| rr.is_a?(D::RRSIG) }, "DO=1 client keeps RRSIG")
  end

  def test_tampered_rrsig_fails_closed
    build_signed_map(tamper: true)
    start_stub
    resp = driver.resolve(query("signed.example.", do_flag: true))
    assert_equal W::RCODE[:servfail], resp.header.rcode, "bogus (tampered RRSIG) must SERVFAIL, not return the answer"
  end
end
