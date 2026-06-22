# frozen_string_literal: true

require "test_helper"
require "smart_driver"

# DNSSEC end-to-end for the NXDOMAIN path (ADR-043, cascade 3): a non-existent
# name in a signed zone produces an authenticated NSEC denial. The 2nd-pass
# validator must see the NSEC records in the response — broken pre-fix because
# finalize_nx stripped them down to SOA-only.
class TestDnssecNegativeE2E < Minitest::Test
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

  def test_do1_nxdomain_carries_authenticated_nsec
    response = @driver.resolve(query("missing.example.", do_flag: true), qname_minimization: false)
    assert_equal W::RCODE[:nxdomain], response.header.rcode
    assert_equal 1, response.header.ad,
      "authenticated denial sets AD (validator found NSEC+RRSIG, chain → secure)"
    assert(response.authority.any? { |rr| rr.is_a?(D::NSEC) },
      "NSEC proof must reach the DO=1 client (RFC 6840 §5.9)")
  end

  def test_do0_nxdomain_strips_nsec_and_clears_ad
    response = @driver.resolve(query("missing.example.", do_flag: false), qname_minimization: false)
    assert_equal W::RCODE[:nxdomain], response.header.rcode
    assert_equal 0, response.header.ad
    refute(response.authority.any? { |rr| rr.is_a?(D::NSEC) },
      "DO=0: NSEC must not be sent to the client")
    refute(response.authority.any? { |rr| rr.is_a?(D::RRSIG) },
      "DO=0: RRSIG must not be sent to the client either")
    # The SOA stays in authority for the client to compute negative caching TTL.
    assert(response.authority.any? { |rr| rr.is_a?(W::RR::SOA) }, "SOA preserved for non-DO clients")
  end
end
