# frozen_string_literal: true

require "test_helper"

# A CNAME usually points into a different zone, so following it must restart the
# target's resolution from the root hints (not keep the previous zone's servers),
# reset the per-qname minimization progress and delegation depth, and accumulate
# the CNAME RR so the final answer carries the whole chain back to the client.
# (Regression: cross-zone CNAMEs like www.youtube.com previously SERVFAIL'd.)
class TestIterativeCnameCrossZone < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  ROOT = I::NSCandidate.new(name: "a.root-servers.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")

  def root_hints
    [ROOT]
  end

  # Drive a fresh resolution up to the :need_query phase.
  def primed(qname:, qmin: false, limits: S::LIMITS_V0)
    query = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    state = I.initial(query: query, limits: limits, root_hints: root_hints, qname_minimization: qmin)
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    I.apply_random_bytes(state, "\x00" * 18)
  end

  # Refresh expected_case/txid for the current qname/progress (after a restart).
  def reprime(state, now)
    state = I.apply_clock(state, now)
    I.apply_random_bytes(state, "\x00" * 18)
  end

  def auth_candidate(zone)
    I::NSCandidate.new(name: "ns.#{zone}", addr: IPAddr.new("192.0.2.1").freeze, ttl: 3600, zone_cut: zone)
  end

  # Build a response that matches the state's outgoing question (qname case +
  # qtype), carrying the given answer RRs.
  def response_with(state, answers, aa: 1, rcode: 0, authority: [])
    _, oqt = I.outgoing_question(state)
    rq = W::Question.new(qname: state.expected_case, qtype: oqt, qclass: state.qclass)
    W::Message.new(
      header: W::Header.new(
        id: state.last_sent_tx, qr: 1, opcode: 0, aa: aa, tc: 0, rd: 0, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: rcode,
        qd_count: 1, an_count: answers.length, ns_count: authority.length, ar_count: 0
      ),
      questions: [rq].freeze, answers: answers.freeze,
      authority: authority.freeze, additional: [].freeze, edns: nil
    )
  end

  def cname_response(state, target)
    response_with(state, [W::RR::CNAME.new(name: state.qname, ttl: 60, target: target)])
  end

  def a_response(state, ip)
    response_with(state, [W::RR::A.new(name: state.qname, ttl: 60, addr: IPAddr.new(ip).freeze)])
  end

  def test_cross_zone_cname_restarts_from_root_hints
    state = primed(qname: "www.example.com.")
    # Pretend we are deep at example.com's auth servers (non-root) with depth>0.
    state = state.with(current_ns_candidates: [auth_candidate("example.com.")].freeze, depth: 5)

    state = I.apply_response(state, W.encode(cname_response(state, "target.other.net.")), state.inflight_addr)

    refute_equal :failed, state.phase
    assert_equal "target.other.net.", state.qname
    assert_equal root_hints, state.current_ns_candidates, "must restart from root hints, not stale zone servers"
    assert_equal 0, state.depth, "delegation depth resets for the restarted target"
    assert_equal 1, state.cname_answer_rrs.length
    assert_equal "www.example.com.", state.cname_answer_rrs.first.name
    assert_equal "target.other.net.", state.cname_answer_rrs.first.target
  end

  def test_cname_chain_accumulated_and_returned_with_answer
    state = primed(qname: "www.example.com.")

    state = I.apply_response(state, W.encode(cname_response(state, "a.cdn.net.")), state.inflight_addr)
    assert_equal "a.cdn.net.", state.qname
    assert_equal 1, state.cname_answer_rrs.length

    state = reprime(state, 2.0)
    state = I.apply_response(state, W.encode(cname_response(state, "b.cdn.net.")), state.inflight_addr)
    assert_equal "b.cdn.net.", state.qname
    assert_equal 2, state.cname_answer_rrs.length

    state = reprime(state, 3.0)
    state = I.apply_response(state, W.encode(a_response(state, "203.0.113.5")), state.inflight_addr)

    assert_equal :done, state.phase
    answers = state.final.answers
    assert_equal [W::RR::CNAME, W::RR::CNAME, W::RR::A], answers.map(&:class),
      "client answer must carry the full CNAME chain plus the final address"
    assert_equal "203.0.113.5", answers.last.addr.to_s
    # The response question stays the ORIGINAL client qname so the client can
    # match the answer (a bare target A with no CNAME would be rejected).
    assert_equal "www.example.com.", state.final.questions.first.qname
    assert_equal W::RCODE[:noerror], state.final.header.rcode
  end

  # Each CNAME hop is a fresh name lookup, so following one restores the per-qname
  # sidequery budget and out-of-bailiwick target counter. Without this, a long
  # cross-zone chain whose hops each need glueless OOB NS sidequeries (e.g.
  # console.aws.amazon.com, 6 hops to separate awsdns zones) exhausts the shared
  # budget and SERVFAILs even though each hop is cheap.
  def test_cname_resets_sidequery_budget_and_oob_per_hop
    state = primed(qname: "www.example.com.")
    # Simulate a hop that nearly drained the shared budget / OOB target counter.
    state = state.with(sidequery_budget: 1, oob_targets_used: S::LIMITS_V0.max_out_of_bailiwick_target)

    state = I.apply_response(state, W.encode(cname_response(state, "target.other.net.")), state.inflight_addr)

    assert_equal "target.other.net.", state.qname
    assert_equal S::LIMITS_V0.sidequery_budget, state.sidequery_budget,
      "each CNAME hop gets a fresh sidequery budget (total bounded by max_cname_chain)"
    assert_equal 0, state.oob_targets_used, "OOB target counter resets per CNAME hop"
  end

  # A CNAME encountered INSIDE a sidequery sub-resolution must NOT reset the
  # budget: resume_parent propagates the sub's budget back to the parent, so a
  # reset there would refill the parent's shared per-resolution DoS budget.
  def test_cname_inside_sidequery_sub_does_not_reset_budget
    sub = primed(qname: "ns.example.net.")
    parent = primed(qname: "www.example.com.")
    sub = sub.with(parent: parent, sidequery: {ns_name: "ns.example.net.", family: :A}.freeze, sidequery_budget: 3)

    sub = I.apply_response(sub, W.encode(cname_response(sub, "real.example.org.")), sub.inflight_addr)

    assert_equal "real.example.org.", sub.qname
    assert_equal 3, sub.sidequery_budget, "a CNAME inside a sidequery sub keeps the shared budget"
  end

  # RFC 2308 §1: in a response whose answer section carries a CNAME chain, the
  # NXDOMAIN rcode applies to the chain's LAST name, not to qname — the resolver
  # must follow the CNAME (restarting the target from the root) instead of
  # returning NXDOMAIN. (Regression: online.royalbluetea.com — its authoritative
  # server also hosts a stale remnant of the CNAME target's zone and answers
  # "CNAME user.shop-pro.jp + NXDOMAIN" from the remnant, while the target
  # resolves fine via the real delegation.)
  def test_nxdomain_with_cname_answer_follows_chain_from_root
    state = primed(qname: "online.example.com.")
    state = state.with(current_ns_candidates: [auth_candidate("example.com.")].freeze, depth: 3)

    stale_soa = W::RR::SOA.new(
      name: "other.test.", ttl: 3600, mname: "ns.other.test.", rname: "admin.other.test.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    msg = response_with(
      state,
      [W::RR::CNAME.new(name: state.qname, ttl: 60, target: "user.other.test.")],
      rcode: W::RCODE[:nxdomain],
      authority: [stale_soa]
    )
    state = I.apply_response(state, W.encode(msg), state.inflight_addr)

    refute_equal :done, state.phase, "must not finalize the lying NXDOMAIN"
    refute_equal :failed, state.phase
    assert_equal "user.other.test.", state.qname
    assert_equal root_hints, state.current_ns_candidates,
      "target restarts from root hints; the CNAME-answering server's opinion of the target zone is not trusted"
    assert_equal 1, state.cname_answer_rrs.length

    # Drive the restarted target to a normal answer to prove the chain settles.
    state = reprime(state, 2.0)
    state = I.apply_response(state, W.encode(a_response(state, "203.0.113.9")), state.inflight_addr)
    assert_equal :done, state.phase
    assert_equal W::RCODE[:noerror], state.final.header.rcode
    assert_equal [W::RR::CNAME, W::RR::A], state.final.answers.map(&:class)
  end

  # A qtype=CNAME query is exempt from the chain-following rule: the CNAME RR
  # itself would be the answer, so there is no chain to chase and the negative
  # is finalized as-is.
  def test_nxdomain_with_cname_answer_for_cname_qtype_finalizes
    query = WireBuilder.query(qname: "online.example.com.", qtype: W::TYPE[:CNAME])
    state = I.initial(query: query, limits: S::LIMITS_V0, root_hints: root_hints, qname_minimization: false)
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    state = I.apply_random_bytes(state, "\x00" * 18)

    msg = response_with(
      state,
      [W::RR::CNAME.new(name: state.qname, ttl: 60, target: "user.other.test.")],
      rcode: W::RCODE[:nxdomain]
    )
    state = I.apply_response(state, W.encode(msg), state.inflight_addr)

    assert_equal :done, state.phase
    assert_equal W::RCODE[:nxdomain], state.final.header.rcode
  end

  def test_qmin_progress_recomputed_after_cname
    state = primed(qname: "www.example.com.", qmin: true)
    # Advance to the final minimization stage so a CNAME can be returned.
    state = state.with(minimization_progress: 2)
    state = reprime(state, 1.0)
    oqn, oqt = I.outgoing_question(state)
    assert_equal "www.example.com.", oqn
    assert_equal W::TYPE[:A], oqt

    state = I.apply_response(state, W.encode(cname_response(state, "t.io.")), state.inflight_addr)

    assert_equal "t.io.", state.qname
    assert_equal 0, state.minimization_progress, "minimization restarts at 0 for the new qname under QMIN"
    oqn2, oqt2 = I.outgoing_question(state)
    assert_equal "io.", oqn2, "QMIN intermediate query for the restarted target"
    assert_equal W::TYPE[:NS], oqt2
  end
end
