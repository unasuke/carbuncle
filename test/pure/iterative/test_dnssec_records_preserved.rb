# frozen_string_literal: true

require "test_helper"

# Regression for the "all-insecure in production" bug: when the iterative state
# machine finalizes a response, it must KEEP the DNSSEC records (RRSIG covering
# the answer / NSEC + RRSIG in the authority for NXDOMAIN/NODATA) so the 2nd-pass
# validator (Shared::DnssecValidation.build_chain) can find them. Today
# finalize_answer/finalize_nx/finalize_nodata pass only the typed answer or just
# the SOA, dropping every DNSSEC record before the validator ever sees the
# response — so rrset.rrsigs is empty and validation collapses to :insecure.
#
# These tests reproduce the bug at the state-machine layer (no crypto needed;
# we only need the RRSIG/NSEC structs to flow through). They are EXPECTED TO FAIL
# until the assembly is fixed.
class TestIterativeDnssecRecordsPreserved < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  ROOT = I::NSCandidate.new(name: "a.root.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")

  # Drive to :need_query (UDP) for a real iterative lookup against the single
  # candidate — same fixture pattern as test_tcp_fallback.rb.
  def primed(qname)
    q = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    st = I.initial(query: q, limits: S::LIMITS_V0, root_hints: [ROOT], qname_minimization: false, dnssec: true)
    st = I.apply_cache_hit(st, nil)
    st = st.with(current_ns_candidates: [ROOT].freeze)
    st = I.apply_clock(st, 1.0)
    I.apply_random_bytes(st, "\x00".b * 18)
  end

  def mkmsg(state, answers: [], authority: [], additional: [], aa: 1, rcode: 0)
    _, oqt = I.outgoing_question(state)
    rq = W::Question.new(qname: state.expected_case, qtype: oqt, qclass: state.qclass)
    W::Message.new(
      header: W::Header.new(id: state.last_sent_tx, qr: 1, opcode: 0, aa: aa, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: rcode, qd_count: 1, an_count: answers.length,
        ns_count: authority.length, ar_count: additional.length),
      questions: [rq].freeze, answers: answers.freeze, authority: authority.freeze,
      additional: additional.freeze, edns: nil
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

  def test_positive_answer_preserves_covering_rrsig
    st = primed("x.example.")
    I.next_action(st) # :query_ns
    a = W::RR::A.new(name: "x.example.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)
    rrsig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:A], signer: "example.")

    st = I.apply_response(st, W.encode(mkmsg(st, answers: [a, rrsig])), st.inflight_addr)

    assert_equal :done, I.next_action(st)[0]
    final = st.final
    assert(final.answers.any? { |rr| rr.is_a?(W::RR::A) }, "A record kept (sanity)")
    assert(final.answers.any? { |rr| rr.is_a?(D::RRSIG) && rr.type_covered == W::TYPE[:A] },
      "RRSIG covering A must be preserved so the 2nd-pass validator can verify it; " \
      "dropping it forces DnssecValidation.build_chain to insecure")
  end

  # Phase 6 spec R-05: a wildcard-expanded answer needs the authority's NSEC
  # proof, so it must survive finalize_answer.
  def test_positive_answer_preserves_authority_nsec_proof
    st = primed("x.example.")
    I.next_action(st) # :query_ns
    a = W::RR::A.new(name: "x.example.", ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)
    rrsig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:A], signer: "example.")
    nsec = D::NSEC.new(name: "example.", ttl: 60, next_domain: "z.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS], W::TYPE[:NSEC], W::TYPE[:RRSIG]].freeze)
    nsec_sig = fake_rrsig(name: "example.", type_covered: W::TYPE[:NSEC], signer: "example.")

    st = I.apply_response(st, W.encode(mkmsg(st, answers: [a, rrsig], authority: [nsec, nsec_sig])), st.inflight_addr)

    assert_equal :done, I.next_action(st)[0]
    assert(st.final.authority.any? { |rr| rr.is_a?(D::NSEC) }, "NSEC proof kept in the authority")
    assert(st.final.authority.any? { |rr| rr.is_a?(D::RRSIG) && rr.type_covered == W::TYPE[:NSEC] })
  end

  # Phase 6 spec B-3: the RRSIG over each followed CNAME stays in the final
  # answer so every hop can be validated.
  def test_followed_cname_keeps_its_rrsig
    st = primed("x.example.")
    I.next_action(st) # :query_ns
    cname = W::RR::CNAME.new(name: "x.example.", ttl: 60, target: "y.example.")
    sig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:CNAME], signer: "example.")
    st = I.apply_response(st, W.encode(mkmsg(st, answers: [cname, sig])), st.inflight_addr)
    assert(st.cname_answer_rrs.any? { |rr| rr.is_a?(D::RRSIG) && rr.type_covered == W::TYPE[:CNAME] },
      "the CNAME's RRSIG is carried with the chain")
  end

  def test_nxdomain_preserves_nsec_and_rrsigs_in_authority
    st = primed("missing.example.")
    I.next_action(st)
    soa = W::RR::SOA.new(name: "example.", ttl: 300, mname: "ns.example.", rname: "a.example.",
      serial: 1, refresh: 3600, retry: 600, expire: 1_209_600, minimum: 300)
    nsec = D::NSEC.new(name: "example.", ttl: 300, next_domain: "z.example.",
      types: [W::TYPE[:SOA], W::TYPE[:NS]].freeze)
    soa_rrsig = fake_rrsig(name: "example.", type_covered: W::TYPE[:SOA], signer: "example.")
    nsec_rrsig = fake_rrsig(name: "example.", type_covered: W::TYPE[:NSEC], signer: "example.")

    msg = mkmsg(st, authority: [soa, nsec, soa_rrsig, nsec_rrsig], rcode: W::RCODE[:nxdomain])
    st = I.apply_response(st, W.encode(msg), st.inflight_addr)

    assert_equal :done, I.next_action(st)[0]
    auth = st.final.authority
    assert(auth.any? { |rr| rr.is_a?(W::RR::SOA) }, "SOA kept (sanity)")
    assert(auth.any? { |rr| rr.is_a?(D::NSEC) },
      "NSEC must be preserved in the NXDOMAIN response so the validator can authenticate the denial")
    assert(auth.any? { |rr| rr.is_a?(D::RRSIG) && rr.type_covered == W::TYPE[:NSEC] },
      "RRSIG covering NSEC must be preserved for the denial chain")
    assert(auth.any? { |rr| rr.is_a?(D::RRSIG) && rr.type_covered == W::TYPE[:SOA] },
      "RRSIG covering SOA must be preserved")
  end

  def test_nodata_preserves_nsec_and_rrsigs_in_authority
    st = primed("x.example.")
    I.next_action(st)
    soa = W::RR::SOA.new(name: "example.", ttl: 300, mname: "ns.example.", rname: "a.example.",
      serial: 1, refresh: 3600, retry: 600, expire: 1_209_600, minimum: 300)
    nsec = D::NSEC.new(name: "x.example.", ttl: 300, next_domain: "z.example.",
      types: [W::TYPE[:AAAA]].freeze) # types bitmap proves A is absent here
    soa_rrsig = fake_rrsig(name: "example.", type_covered: W::TYPE[:SOA], signer: "example.")
    nsec_rrsig = fake_rrsig(name: "x.example.", type_covered: W::TYPE[:NSEC], signer: "example.")

    # NODATA: NOERROR + no answer of qtype + SOA in authority
    msg = mkmsg(st, answers: [], authority: [soa, nsec, soa_rrsig, nsec_rrsig], rcode: 0)
    st = I.apply_response(st, W.encode(msg), st.inflight_addr)

    assert_equal :done, I.next_action(st)[0]
    auth = st.final.authority
    assert(auth.any? { |rr| rr.is_a?(D::NSEC) },
      "NSEC must be preserved in the NODATA response (proves the absence of the qtype)")
    assert(auth.any? { |rr| rr.is_a?(D::RRSIG) },
      "denial-chain RRSIGs must be preserved")
  end
end
