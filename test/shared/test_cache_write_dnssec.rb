# frozen_string_literal: true

require "test_helper"

# Cache RRSIG/NSEC round-trip for DNSSEC validation on cache hit (ADR-043,
# cascade 5). cache_write.answer_entry must split the DNSSEC auxiliary records
# out of the upstream response into entry.rrsig; build_response_from_cache must
# fold them back into the reconstructed message so the 2nd-pass validator can
# find them (build_chain checks rrset.rrsigs / denial_rrsets) and produce the
# same dnssec_state on hit as it did on miss.
class TestCacheWriteDnssec < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  I = Carbuncle::Resolver::Pure::Iterative
  C = Carbuncle::Resolver::Pure::Cache
  CW = Carbuncle::Resolver::Shared::CacheWrite
  S = Carbuncle::Resolver::Shared

  ROOT = I::NSCandidate.new(name: "a.root.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")

  def fake_rrsig(name:, type_covered:, signer:, ttl: 60)
    D::RRSIG.new(
      name: name, ttl: ttl, type_covered: type_covered, algorithm: 13,
      labels: name.delete_suffix(".").split(".").length, original_ttl: ttl,
      expiration: 2_000_000_000, inception: 1_000_000_000,
      key_tag: 12345, signer_name: signer, signature: "\x00".b * 64
    )
  end

  def fake_response(answers: [], authority: [], rcode: 0, qname: "x.example.")
    q = W::Question.new(qname: qname, qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    W::Message.new(
      header: W::Header.new(id: 1, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 0, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: rcode,
        qd_count: 1, an_count: answers.length, ns_count: authority.length, ar_count: 0),
      questions: [q].freeze, answers: answers.freeze, authority: authority.freeze,
      additional: [].freeze, edns: nil
    )
  end

  # === answer_entry ===

  # Phase 6 spec B-5 (R-13): a validated entry is served without validating
  # again, so its TTL may not outlive the RRSIG's Original TTL or expiration.
  def test_validated_entry_ttl_is_capped_by_the_rrsig
    a = W::RR::A.new(name: "x.example.", ttl: 86_400, addr: IPAddr.new("192.0.2.55").freeze)
    rrsig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:A], signer: "example.", ttl: 60)
    q = W::Question.new(qname: "x.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    resp = fake_response(answers: [a, rrsig])

    entry = CW.answer_entry(question: q, response: resp, limits: S::LIMITS_V0, now: 1.0,
      dnssec_state: :secure, wall_now: 1_000_000_000)
    assert_equal :secure, entry.dnssec_state
    assert_equal 60, entry.ttl, "Original TTL 60 wins over the replayed 86400"

    near_expiry = CW.answer_entry(question: q, response: resp, limits: S::LIMITS_V0, now: 1.0,
      dnssec_state: :secure, wall_now: rrsig.expiration - 10)
    assert_equal 10, near_expiry.ttl, "ten seconds before the signature expires"

    unvalidated = CW.answer_entry(question: q, response: resp, limits: S::LIMITS_V0, now: 1.0)
    assert_equal :indeterminate, unvalidated.dnssec_state
    assert_equal 60, unvalidated.ttl, "unvalidated: wire TTL capped at the RRset minimum (the RRSIG's 60)"
  end

  def test_positive_entry_splits_rrsig_out_of_rdata
    a = W::RR::A.new(name: "x.example.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)
    rrsig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:A], signer: "example.")
    q = W::Question.new(qname: "x.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)

    entry = CW.answer_entry(question: q, response: fake_response(answers: [a, rrsig]),
      limits: S::LIMITS_V0, now: 1.0)

    assert_equal [a], entry.rdata, "rdata keeps the typed RR only (RRSIG is split out)"
    assert_equal [rrsig], entry.rrsig, "rrsig captures the covering RRSIG for revalidation on hit"
    refute entry.negative
  end

  def test_positive_entry_with_no_rrsig_keeps_rrsig_nil
    a = W::RR::A.new(name: "x.example.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)
    q = W::Question.new(qname: "x.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)

    entry = CW.answer_entry(question: q, response: fake_response(answers: [a]),
      limits: S::LIMITS_V0, now: 1.0)

    assert_equal [a], entry.rdata
    assert_nil entry.rrsig, "non-DNSSEC path leaves rrsig nil (byte-identical to pre-fix shape)"
  end

  def test_nxdomain_entry_captures_nsec_and_rrsigs_alongside_soa
    soa = W::RR::SOA.new(name: "example.", ttl: 300, mname: "ns.example.", rname: "a.example.",
      serial: 1, refresh: 3600, retry: 600, expire: 1_209_600, minimum: 300)
    nsec = D::NSEC.new(name: "example.", ttl: 300, next_domain: "z.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS]].freeze)
    soa_rrsig = fake_rrsig(name: "example.", type_covered: W::TYPE[:SOA], signer: "example.")
    nsec_rrsig = fake_rrsig(name: "example.", type_covered: W::TYPE[:NSEC], signer: "example.")
    q = W::Question.new(qname: "missing.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)

    response = fake_response(authority: [soa, nsec, soa_rrsig, nsec_rrsig],
      rcode: W::RCODE[:nxdomain], qname: "missing.example.")
    entry = CW.answer_entry(question: q, response: response, limits: S::LIMITS_V0, now: 1.0)

    assert_equal :nxdomain, entry.negative
    assert_equal soa, entry.negative_soa, "SOA still goes into negative_soa (no behaviour change)"
    assert_equal [nsec, soa_rrsig, nsec_rrsig], entry.rrsig,
      "NSEC and RRSIGs are kept in rrsig so the denial chain can authenticate the hit"
  end

  def test_nodata_entry_captures_nsec_and_rrsigs_alongside_soa
    soa = W::RR::SOA.new(name: "example.", ttl: 300, mname: "ns.example.", rname: "a.example.",
      serial: 1, refresh: 3600, retry: 600, expire: 1_209_600, minimum: 300)
    nsec = D::NSEC.new(name: "x.example.", ttl: 300, next_domain: "z.example.",
      types: [W::TYPE[:AAAA]].freeze)
    nsec_rrsig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:NSEC], signer: "example.")
    q = W::Question.new(qname: "x.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)

    response = fake_response(authority: [soa, nsec, nsec_rrsig], rcode: 0, qname: "x.example.")
    entry = CW.answer_entry(question: q, response: response, limits: S::LIMITS_V0, now: 1.0)

    assert_equal :nodata, entry.negative
    assert_equal soa, entry.negative_soa
    assert_equal [nsec, nsec_rrsig], entry.rrsig
  end

  # === build_response_from_cache round-trip ===
  # Drive a state to the cache-hit chokepoint, hand it a cached Entry, and
  # assert the reconstructed Wire::Message carries the DNSSEC records the
  # validator looks for.

  def primed_for_qname(qname)
    q = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    I.initial(query: q, limits: S::LIMITS_V0, root_hints: [ROOT], qname_minimization: false, dnssec: true)
  end

  def test_cache_hit_reconstructs_answer_with_rrsig
    a = W::RR::A.new(name: "x.example.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)
    rrsig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:A], signer: "example.")
    q = W::Question.new(qname: "x.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    entry = CW.answer_entry(question: q, response: fake_response(answers: [a, rrsig]),
      limits: S::LIMITS_V0, now: 1.0)

    st = I.apply_cache_hit(primed_for_qname("x.example."), entry, 1.0)
    assert_equal :done, I.next_action(st)[0]

    final = st.final
    assert(final.answers.any? { |rr| rr.is_a?(W::RR::A) }, "A is reconstructed (sanity)")
    assert(final.answers.any? { |rr| rr.is_a?(D::RRSIG) },
      "RRSIG is reconstructed from entry.rrsig so the cached-hit validator path can verify")
  end

  # Phase 6 spec R-05: the wildcard proof round-trips through the cache and
  # comes back in the authority section, not the answer.
  def test_cache_hit_reconstructs_wildcard_proof_in_authority
    a = W::RR::A.new(name: "x.example.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)
    rrsig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:A], signer: "example.")
    nsec = D::NSEC.new(name: "example.", ttl: 60, next_domain: "z.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS], W::TYPE[:NSEC], W::TYPE[:RRSIG]].freeze)
    nsec_sig = fake_rrsig(name: "example.", type_covered: W::TYPE[:NSEC], signer: "example.")
    q = W::Question.new(qname: "x.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    entry = CW.answer_entry(question: q, response: fake_response(answers: [a, rrsig], authority: [nsec, nsec_sig]),
      limits: S::LIMITS_V0, now: 1.0)

    st = I.apply_cache_hit(primed_for_qname("x.example."), entry, 1.0)
    final = st.final
    assert(final.answers.any? { |rr| rr.is_a?(D::RRSIG) && rr.type_covered == W::TYPE[:A] })
    refute(final.answers.any? { |rr| rr.is_a?(D::NSEC) }, "NSEC must not land in the answer")
    assert(final.authority.any? { |rr| rr.is_a?(D::NSEC) })
    assert(final.authority.any? { |rr| rr.is_a?(D::RRSIG) && rr.type_covered == W::TYPE[:NSEC] })
  end

  # Phase 6 spec R-17 (b): a CNAME chain that ended in NXDOMAIN comes back
  # from the cache with the chain (and its RRSIG) in the answer section.
  def test_cache_hit_keeps_the_cname_chain_of_a_negative
    cname = W::RR::CNAME.new(name: "x.example.", ttl: 60, target: "gone.other.")
    cname_sig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:CNAME], signer: "example.")
    soa = W::RR::SOA.new(name: "other.", ttl: 60, mname: "ns.other.", rname: "h.other.",
      serial: 1, refresh: 1, retry: 1, expire: 1, minimum: 60)
    nsec = D::NSEC.new(name: "other.", ttl: 60, next_domain: "z.other.", types: [W::TYPE[:SOA], W::TYPE[:NSEC]].freeze)
    nsec_sig = fake_rrsig(name: "other.", type_covered: W::TYPE[:NSEC], signer: "other.")
    q = W::Question.new(qname: "x.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    entry = CW.answer_entry(question: q,
      response: fake_response(rcode: W::RCODE[:nxdomain], answers: [cname, cname_sig], authority: [soa, nsec, nsec_sig]),
      limits: S::LIMITS_V0, now: 1.0)
    assert_equal :nxdomain, entry.negative

    final = I.apply_cache_hit(primed_for_qname("x.example."), entry, 1.0).final
    assert_equal W::RCODE[:nxdomain], final.header.rcode
    assert(final.answers.any? { |rr| rr.is_a?(W::RR::CNAME) }, "the chain is still in the answer")
    assert(final.answers.any? { |rr| rr.is_a?(D::RRSIG) && rr.type_covered == W::TYPE[:CNAME] })
    assert(final.authority.any? { |rr| rr.is_a?(D::NSEC) })
    refute(final.authority.any? { |rr| rr.is_a?(D::RRSIG) && rr.type_covered == W::TYPE[:CNAME] })
  end

  def test_cache_hit_reconstructs_nxdomain_with_nsec_and_rrsigs
    soa = W::RR::SOA.new(name: "example.", ttl: 300, mname: "ns.example.", rname: "a.example.",
      serial: 1, refresh: 3600, retry: 600, expire: 1_209_600, minimum: 300)
    nsec = D::NSEC.new(name: "example.", ttl: 300, next_domain: "z.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS]].freeze)
    nsec_rrsig = fake_rrsig(name: "example.", type_covered: W::TYPE[:NSEC], signer: "example.")
    q = W::Question.new(qname: "missing.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    entry = CW.answer_entry(question: q, response: fake_response(authority: [soa, nsec, nsec_rrsig],
      rcode: W::RCODE[:nxdomain], qname: "missing.example."), limits: S::LIMITS_V0, now: 1.0)

    st = I.apply_cache_hit(primed_for_qname("missing.example."), entry, 1.0)
    assert_equal :done, I.next_action(st)[0]

    auth = st.final.authority
    assert(auth.any? { |rr| rr.is_a?(W::RR::SOA) }, "SOA kept (sanity)")
    assert(auth.any? { |rr| rr.is_a?(D::NSEC) },
      "NSEC reconstructed so the denial chain has its proof")
    assert(auth.any? { |rr| rr.is_a?(D::RRSIG) },
      "RRSIG covering NSEC reconstructed")
  end
end
