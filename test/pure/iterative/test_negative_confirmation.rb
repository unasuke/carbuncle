# frozen_string_literal: true

require "test_helper"

# Phase 6 spec D-2 (R-17 c): an NXDOMAIN or NODATA is final only with an SOA
# from the zone being asked, at or above qname. Before, the first server to
# deny a name settled it, SOA or not, so one stale or lame server could make a
# name vanish even when the others had it.
class TestIterativeNegativeConfirmation < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  def ns(name, ip, zone) = I::NSCandidate.new(name: name, addr: IPAddr.new(ip).freeze, ttl: 3600, zone_cut: zone)

  def primed(candidates, qname: "x.sub.example.")
    q = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    st = I.initial(query: q, limits: S::LIMITS_V0, root_hints: candidates, qname_minimization: false)
    st = I.apply_cache_hit(st, nil)
    st = st.with(current_ns_candidates: candidates.freeze)
    step(st)
  end

  def step(st, n = 0)
    st = I.apply_clock(st, 1.0 + n)
    I.apply_random_bytes(st, [n].pack("C") * 18)
  end

  def soa(owner)
    W::RR::SOA.new(name: owner, ttl: 300, mname: "ns.#{owner}", rname: "admin.#{owner}",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 120)
  end

  def mkmsg(state, rcode: 0, answers: [], authority: [], additional: [])
    rq = W::Question.new(qname: state.expected_case, qtype: state.qtype, qclass: state.qclass)
    W::Message.new(
      header: W::Header.new(id: state.last_sent_tx, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: rcode, qd_count: 1, an_count: answers.length,
        ns_count: authority.length, ar_count: additional.length),
      questions: [rq].freeze, answers: answers.freeze, authority: authority.freeze,
      additional: additional.freeze, edns: nil
    )
  end

  def nx(st, authority) = mkmsg(st, rcode: W::RCODE[:nxdomain], authority: authority)
  def nodata(st, authority) = mkmsg(st, authority: authority)
  def a_rr(name) = W::RR::A.new(name: name, ttl: 60, addr: IPAddr.new("198.51.100.9").freeze)
  def respond(st, msg) = I.apply_response(st, W.encode(msg), st.inflight_addr)

  def sub_servers
    [ns("ns1.sub.example.", "192.0.2.1", "sub.example."), ns("ns2.sub.example.", "192.0.2.2", "sub.example.")]
  end

  def test_an_nxdomain_with_the_zone_s_soa_is_final
    st = primed(sub_servers)
    after = respond(st, nx(st, [soa("sub.example.")]))
    assert_equal :done, after.phase
    assert_equal W::RCODE[:nxdomain], after.final.header.rcode
    assert(after.final.authority.any? { |rr| rr.is_a?(W::RR::SOA) })
  end

  def test_an_soa_below_the_zone_cut_and_above_qname_confirms
    st = primed([ns("a.root.test.", "192.0.2.1", ".")])
    after = respond(st, nx(st, [soa("example.")]))
    assert_equal :done, after.phase, "the root's servers may answer for example. too"
  end

  def test_an_nxdomain_without_an_soa_asks_the_next_server
    st = primed(sub_servers)
    after = respond(st, nx(st, []))
    refute_equal :done, after.phase
    assert_equal :nxdomain, after.unconfirmed_negative[:kind]

    st = step(after, 1)
    assert_equal IPAddr.new("192.0.2.2"), st.inflight_addr
    done = respond(st, mkmsg(st, answers: [a_rr(st.qname)]))
    assert_equal :done, done.phase
    assert_equal W::RCODE[:noerror], done.final.header.rcode, "the other server had the name"
    refute_empty done.final.answers
  end

  def test_a_parent_zone_s_soa_does_not_confirm
    st = primed(sub_servers)
    after = respond(st, nx(st, [soa("example.")]))
    refute_equal :done, after.phase, "a stale parent zone on the child's server"
  end

  def test_a_sibling_zone_s_soa_does_not_confirm_a_nodata
    st = primed(sub_servers)
    after = respond(st, nodata(st, [soa("other.example.")]))
    refute_equal :done, after.phase
    assert_equal :nodata, after.unconfirmed_negative[:kind]
  end

  def test_when_no_server_confirms_the_client_still_gets_the_negative_without_the_soa
    st = primed(sub_servers)
    st = respond(st, nx(st, [soa("example.")]))
    st = step(st, 1)
    st = respond(st, nx(st, []))
    assert_equal :done, st.phase
    assert_equal W::RCODE[:nxdomain], st.final.header.rcode, "same result as before for a broken zone"
    refute(st.final.authority.any? { |rr| rr.is_a?(W::RR::SOA) }, "no SOA, so nobody caches it")
  end

  def test_unconfirmed_nodata_falls_back_to_nodata
    st = primed(sub_servers)
    st = respond(st, nodata(st, [soa("other.example.")]))
    st = step(st, 1)
    st = respond(st, nodata(st, [soa("other.example.")]))
    assert_equal :done, st.phase
    assert_equal W::RCODE[:noerror], st.final.header.rcode
    assert_empty st.final.answers
  end

  # A referral from another server of the zone means it knew better than the
  # one that denied the name: if the child then fails, that is a SERVFAIL, not
  # the first server's NXDOMAIN.
  def test_a_referral_forgets_the_unconfirmed_negative
    parent = [ns("ns1.example.", "192.0.2.1", "example."), ns("ns2.example.", "192.0.2.2", "example.")]
    st = primed(parent)
    st = respond(st, nx(st, []))
    st = step(st, 1)
    referral = mkmsg(st,
      authority: [W::RR::NS.new(name: "sub.example.", ttl: 3600, nsdname: "ns.sub.example.")],
      additional: [W::RR::A.new(name: "ns.sub.example.", ttl: 3600, addr: IPAddr.new("192.0.2.9").freeze)])
    st = respond(st, referral)
    assert_nil st.unconfirmed_negative
    st = step(st, 2)
    st = I.apply_response(st, nil, st.inflight_addr) # the child's only server is down
    st = I.apply_cache_put_done(st) while I.next_action(st)[0] == :cache_put
    assert_equal [:fail, :servfail], I.next_action(st)
  end
end
