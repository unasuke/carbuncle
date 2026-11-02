# frozen_string_literal: true

require "test_helper"

# Phase 6 spec D-1 (R-18): only NOERROR and NXDOMAIN carry an answer. Before,
# apply_response looked at no rcode but NXDOMAIN, so a SERVFAIL or REFUSED that
# happened to carry an answer or a referral was taken as one.
class TestIterativeRcode < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  NS1 = I::NSCandidate.new(name: "a.root.test.", addr: IPAddr.new("192.0.2.1").freeze, ttl: 3600, zone_cut: ".")
  NS2 = I::NSCandidate.new(name: "b.root.test.", addr: IPAddr.new("192.0.2.2").freeze, ttl: 3600, zone_cut: ".")

  def primed(candidates, qname: "x.example.", qmin: false, progress: nil)
    q = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    st = I.initial(query: q, limits: S::LIMITS_V0, root_hints: candidates, qname_minimization: qmin)
    st = st.with(minimization_progress: progress) if progress
    st = I.apply_cache_hit(st, nil)
    st = st.with(current_ns_candidates: candidates.freeze)
    st = I.apply_clock(st, 1.0)
    I.apply_random_bytes(st, "\x00".b * 18)
  end

  def mkmsg(state, rcode:, answers: [], authority: [], additional: [])
    _, oqt = I.outgoing_question(state)
    rq = W::Question.new(qname: state.expected_case, qtype: oqt, qclass: state.qclass)
    W::Message.new(
      header: W::Header.new(id: state.last_sent_tx, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: rcode, qd_count: 1, an_count: answers.length,
        ns_count: authority.length, ar_count: additional.length),
      questions: [rq].freeze, answers: answers.freeze, authority: authority.freeze,
      additional: additional.freeze, edns: nil
    )
  end

  def a_rr(name) = W::RR::A.new(name: name, ttl: 60, addr: IPAddr.new("198.51.100.7").freeze)

  def referral(st)
    {
      authority: [W::RR::NS.new(name: "example.", ttl: 3600, nsdname: "ns.evil.test.")],
      additional: [W::RR::A.new(name: "ns.evil.test.", ttl: 3600, addr: IPAddr.new("203.0.113.66").freeze)]
    }
  end

  def respond(st, msg) = I.apply_response(st, W.encode(msg), st.inflight_addr)

  %i[servfail refused formerr notimp].each do |name|
    define_method(:"test_#{name}_with_an_answer_moves_to_the_next_server") do
      st = primed([NS1, NS2])
      first = st.inflight_addr
      after = respond(st, mkmsg(st, rcode: W::RCODE[name], answers: [a_rr(st.qname)]))
      refute_equal :done, after.phase, "#{name} must not be taken as the answer"
      assert(after.tried_ns.any? { |c| c.addr == first }, "the server that said #{name} counts as tried")
    end
  end

  def test_refused_with_a_referral_is_not_followed
    st = primed([NS1, NS2])
    after = respond(st, mkmsg(st, rcode: W::RCODE[:refused], **referral(st)))
    assert_equal [NS1, NS2], after.current_ns_candidates, "the referral in a REFUSED must not be followed"
    refute_equal :done, after.phase
  end

  def test_the_next_server_s_answer_is_used
    st = primed([NS1, NS2])
    st = respond(st, mkmsg(st, rcode: W::RCODE[:servfail], answers: [a_rr(st.qname)]))
    st = I.apply_clock(st, 1.1)
    st = I.apply_random_bytes(st, "\x01".b * 18)
    refute_equal NS1.addr, st.inflight_addr, "second try goes to the other server"
    st = respond(st, mkmsg(st, rcode: W::RCODE[:noerror], answers: [a_rr(st.qname)]))
    action = I.next_action(st)
    assert_equal :done, action[0]
    assert_equal W::RCODE[:noerror], action[1].header.rcode
  end

  def test_every_server_failing_is_servfail
    st = primed([NS1])
    st = respond(st, mkmsg(st, rcode: W::RCODE[:servfail], answers: [a_rr(st.qname)]))
    assert_equal [:fail, :servfail], I.next_action(st)
  end

  def test_nxdomain_and_noerror_are_still_accepted
    st = primed([NS1, NS2])
    done = respond(st, mkmsg(st, rcode: W::RCODE[:noerror], answers: [a_rr(st.qname)]))
    assert_equal :done, done.phase

    st = primed([NS1, NS2])
    soa = W::RR::SOA.new(name: ".", ttl: 300, mname: "a.root.test.", rname: "admin.test.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300)
    nx = respond(st, mkmsg(st, rcode: W::RCODE[:nxdomain], authority: [soa]))
    assert_equal :done, nx.phase
    assert_equal W::RCODE[:nxdomain], nx.final.header.rcode
  end

  # A minimized query (QMin intermediate stage) that gets an error rcode: the
  # contents are ignored as above, but some authorities answer minimized NS
  # queries with an error while answering the full name, so stop minimizing and
  # ask the same servers the full qname, as Unbound's relaxed mode does.
  def test_an_error_on_a_minimized_query_falls_back_to_the_full_qname
    st = primed([NS1, NS2], qname: "a.b.example.", qmin: true)
    assert I.intermediate_stage?(st)
    after = respond(st, mkmsg(st, rcode: W::RCODE[:refused], **referral(st)))
    assert_equal [NS1, NS2], after.current_ns_candidates, "the referral in a REFUSED must not be followed"
    refute I.intermediate_stage?(after)
    name, type = I.outgoing_question(after)
    assert_equal "a.b.example.", name
    assert_equal W::TYPE[:A], type
  end
end
