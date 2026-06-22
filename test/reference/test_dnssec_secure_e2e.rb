# frozen_string_literal: true

require "test_helper"
require "smart_driver"

# End-to-end DNSSEC validation against the SmartDriverHarness signed 2-zone
# fixture (root + example. with real ECDSA-P256 signatures). Exercises the full
# cascade fixed in ADR-043:
#   - apply_response keeps RRSIG with the answer (no longer dropped)
#   - DS/DNSKEY sub-resolutions return their records (Wire.rr_type fix)
#   - 2nd-pass chain validates back to the trust anchor → AD bit set
#   - DnssecValidation.apply strips DNSSEC records for non-DO clients
class TestDnssecSecureE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  RC = Carbuncle::Resolver::Reference::ResolveCLI

  def setup
    @fixture = SmartDriverHarness.build_signed_stub
    @fixture.stub.start
    @driver = SmartDriverHarness.build_signed_driver(@fixture)
  end

  def teardown
    @fixture&.stub&.stop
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

  def test_do1_query_returns_ad_and_rrsig
    response = @driver.resolve(query("signed.example.", do_flag: true), qname_minimization: false)
    assert_equal W::RCODE[:noerror], response.header.rcode
    a = response.answers.find { |rr| rr.is_a?(W::RR::A) }
    refute_nil a, "expected A record for signed.example."
    assert_equal @fixture.signed_ip, a.addr.to_s
    assert_equal 1, response.header.ad,
      "DO=1: validated-secure response must carry AD=1 (ADR-040 / RFC 6840 §5.7)"
    assert(response.answers.any? { |rr| rr.is_a?(D::RRSIG) },
      "DO=1: RRSIG must be visible to the client (RFC 6840 §5.9)")
  end

  def test_do0_query_strips_rrsig_and_clears_ad
    response = @driver.resolve(query("signed.example.", do_flag: false), qname_minimization: false)
    assert_equal W::RCODE[:noerror], response.header.rcode
    a = response.answers.find { |rr| rr.is_a?(W::RR::A) }
    refute_nil a
    assert_equal @fixture.signed_ip, a.addr.to_s
    assert_equal 0, response.header.ad, "DO=0: AD bit must not be set"
    refute(response.answers.any? { |rr| rr.is_a?(D::RRSIG) },
      "DO=0: RRSIG must be stripped before the response is encoded for the client")
  end
end
