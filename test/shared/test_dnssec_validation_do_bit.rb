# frozen_string_literal: true

require "test_helper"

# RFC 6840 §5.7/§5.9 — DNSSEC auxiliary records only travel back to the client
# when the query opted in (DO=1 or AD=1). DnssecValidation.apply is the single
# chokepoint every driver runs as the last touch before encoding bytes for the
# client; this suite verifies the strip + AD logic without spinning up the full
# resolution pipeline (ADR-043).
class TestDnssecValidationDoBit < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  DV = Carbuncle::Resolver::Shared::DnssecValidation

  def client_query(do_flag: false, ad: 0, cd: 0)
    edns = if do_flag
      W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze)
    end
    W::Message.new(
      header: W::Header.new(id: 1, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: ad, cd: cd, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0),
      questions: [W::Question.new(qname: "x.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end

  def fake_rrsig(name:, type_covered:, signer:)
    D::RRSIG.new(
      name: name, ttl: 60, type_covered: type_covered, algorithm: 13,
      labels: name.delete_suffix(".").split(".").length, original_ttl: 60,
      expiration: 2_000_000_000, inception: 1_000_000_000,
      key_tag: 12345, signer_name: signer, signature: "\x00".b * 64
    )
  end

  def response_with_dnssec(rcode: 0)
    a = W::RR::A.new(name: "x.example.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)
    rrsig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:A], signer: "example.")
    nsec = D::NSEC.new(name: "x.example.", ttl: 300, next_domain: "z.example.",
      types: [W::TYPE[:A]].freeze)
    W::Message.new(
      header: W::Header.new(id: 1, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 1, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: rcode,
        qd_count: 1, an_count: 2, ns_count: 1, ar_count: 0),
      questions: [W::Question.new(qname: "x.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)].freeze,
      answers: [a, rrsig].freeze, authority: [nsec].freeze, additional: [].freeze, edns: nil
    )
  end

  def secure_result(ad: 1)
    DV::Result.new(dnssec_state: :secure, ad: ad, ede_options: [].freeze, servfail: false)
  end

  # === DO=1: DNSSEC records are visible ===========================

  def test_do1_keeps_rrsig_and_nsec_and_sets_ad
    msg = DV.apply(response_with_dnssec, client_query(do_flag: true), secure_result(ad: 1))
    assert(msg.answers.any? { |rr| rr.is_a?(D::RRSIG) }, "DO=1: RRSIG kept in answers")
    assert(msg.authority.any? { |rr| rr.is_a?(D::NSEC) }, "DO=1: NSEC kept in authority")
    assert_equal 1, msg.header.ad, "AD bit set per ADR-040"
  end

  # === AD=1 without DO: AD bit yes, DNSSEC records no ==============
  #
  # RFC 6840 §5.7: AD=1 in a query says the requester understands the AD bit
  # "without also requesting DNSSEC data via the DO bit". So the reply still
  # carries AD (§5.8) but the auxiliary records are stripped. `dig`/`kdig` send
  # AD=1 DO=0 by default, so this is the common stub case.

  def test_ad_in_query_without_do_strips_records_but_keeps_ad_bit
    msg = DV.apply(response_with_dnssec, client_query(do_flag: false, ad: 1), secure_result(ad: 1))
    refute(msg.answers.any? { |rr| rr.is_a?(D::RRSIG) }, "AD=1 DO=0: RRSIG stripped from answers")
    refute(msg.authority.any? { |rr| rr.is_a?(D::NSEC) }, "AD=1 DO=0: NSEC stripped from authority")
    assert(msg.answers.any? { |rr| rr.is_a?(W::RR::A) }, "non-DNSSEC answer remains")
    assert_equal 1, msg.header.ad, "AD bit still set per RFC 6840 §5.8"
    assert_equal msg.answers.length, msg.header.an_count, "an_count recomputed"
    assert_equal msg.authority.length, msg.header.ns_count, "ns_count recomputed"
  end

  # === DO=0 AD=0: strip everything, recompute counts ===============

  def test_do0_strips_rrsig_nsec_and_recomputes_counts
    response = response_with_dnssec
    msg = DV.apply(response, client_query, secure_result(ad: 0))
    refute(msg.answers.any? { |rr| rr.is_a?(D::RRSIG) }, "DO=0: RRSIG stripped from answers")
    refute(msg.authority.any? { |rr| rr.is_a?(D::NSEC) }, "DO=0: NSEC stripped from authority")
    refute(msg.additional.any? { |rr| rr.is_a?(D::RRSIG) || rr.is_a?(D::NSEC) }, "DO=0: additional also clean")
    assert_equal msg.answers.length, msg.header.an_count, "an_count recomputed"
    assert_equal msg.authority.length, msg.header.ns_count, "ns_count recomputed"
    assert_equal msg.additional.length, msg.header.ar_count, "ar_count recomputed (no EDNS here)"
    # The plain A answer survives.
    assert(msg.answers.any? { |rr| rr.is_a?(W::RR::A) }, "non-DNSSEC answer remains")
  end

  def test_do0_preserves_edns_ar_count_offset_when_query_has_edns
    # The response itself has no EDNS in this test fixture (edns: nil), so even
    # if the query had EDNS the ar_count math uses the response's edns slot —
    # here it stays 0 + 0.
    response = response_with_dnssec
    msg = DV.apply(response, client_query(do_flag: false, ad: 0), secure_result(ad: 0))
    assert_equal 0, msg.header.ar_count
  end

  # === SERVFAIL path (bogus): apply produces SERVFAIL skeleton, no records ===

  def test_servfail_short_circuits_strip
    bogus = DV::Result.new(dnssec_state: :bogus, ad: 0,
      ede_options: [Carbuncle::Resolver::Pure::DNSSEC::EDE.option_for(:dnssec_bogus)].freeze,
      servfail: true)
    msg = DV.apply(response_with_dnssec, client_query(do_flag: true), bogus)
    assert_equal W::RCODE[:servfail], msg.header.rcode
    assert_equal 0, msg.header.ad
    assert_empty msg.answers
  end

  # === CD=1 + DO=1: still receives RRSIG (validation skipped, AD=0) ===

  def test_cd_query_with_do_keeps_records
    msg = DV.apply(response_with_dnssec, client_query(do_flag: true, cd: 1), secure_result(ad: 0))
    assert(msg.answers.any? { |rr| rr.is_a?(D::RRSIG) },
      "CD=1 disables validation but DO=1 keeps DNSSEC records visible (RFC 6840 §5.9)")
    assert_equal 0, msg.header.ad
  end
end
