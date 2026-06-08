# frozen_string_literal: true

require "test_helper"

# Delegation cache integration in the iterative state machine: starting a
# resolution from the closest cached delegation (apply_delegation), caching
# referrals + resolved NS addresses (:cache_put), and re-priming from the root
# once when a cache-started resolution hits an infrastructure failure.
class TestIterativeDelegationCache < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  C = Carbuncle::Resolver::Pure::Cache
  S = Carbuncle::Resolver::Shared

  ROOT = I::NSCandidate.new(name: "a.root.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")

  def root_hints = [ROOT]

  def base(qname, qmin: true)
    q = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    I.initial(query: q, limits: S::LIMITS_V0, root_hints: root_hints, qname_minimization: qmin)
  end

  def deleg(zone_cut, ns_name, ip: nil)
    ns = [W::RR::NS.new(name: zone_cut, ttl: 3600, nsdname: ns_name)]
    addrs = ip ? {ns_name => [W::RR::A.new(name: ns_name, ttl: 3600, addr: IPAddr.new(ip).freeze)].freeze} : {ns_name => [].freeze}
    C::Delegation.new(zone_cut: zone_cut, ns_rrs: ns.freeze, addr_rrs_by_name: addrs.freeze)
  end

  # --- cache_lookup internal flag (Ractor in-flight leak guard) ---

  def test_cache_lookup_internal_flag
    st = base("x.com.") # initial client query, phase :need_cache
    assert_equal :cache_lookup, I.next_action(st)[0]
    assert_equal false, I.next_action(st)[2], "initial client lookup uses coalescing :get"
    # A CNAME target (cname_chain non-empty) must NOT register a coalescing
    # in-flight entry — the iterator only drains the initial client qname.
    assert_equal true, I.next_action(st.with(cname_chain: ["orig.example."].freeze))[2]
    # A sub-resolution (parent set) is internal too.
    assert_equal true, I.next_action(st.with(parent: st))[2]
  end

  # --- apply_delegation ---

  def test_need_delegation_emits_lookup
    st = base("x.amazon.com.").with(phase: :need_delegation)
    assert_equal [:delegation_lookup, "x.amazon.com."], I.next_action(st)
  end

  def test_apply_delegation_nil_falls_back_to_root
    st = base("x.amazon.com.").with(phase: :need_delegation)
    st = I.apply_delegation(st, nil)
    assert_equal root_hints, st.current_ns_candidates
    refute st.started_from_delegation_cache
    assert_equal 0, st.minimization_progress, "QMIN restarts at the root"
    assert_equal :need_clock, st.phase
  end

  def test_apply_delegation_injects_candidates_and_progress
    st = base("ap-northeast-1.console.aws.amazon.com.").with(phase: :need_delegation)
    st = I.apply_delegation(st, deleg("amazon.com.", "ns.amazon.com.", ip: "192.0.2.1"))
    c = st.current_ns_candidates
    assert_equal ["ns.amazon.com."], c.map(&:name)
    assert_equal "192.0.2.1", c.first.addr.to_s
    assert_equal "amazon.com.", c.first.zone_cut
    assert st.started_from_delegation_cache
    # zone_cut amazon.com. has 2 labels → QMIN resumes one below it (aws.amazon.com.)
    assert_equal 2, st.minimization_progress
    assert_equal :need_clock, st.phase
  end

  def test_apply_delegation_addressless_ns_is_sidequery_candidate
    st = base("x.example.com.").with(phase: :need_delegation)
    st = I.apply_delegation(st, deleg("example.com.", "ns.out.example.net."))
    assert_nil st.current_ns_candidates.first.addr
  end

  # --- caching referrals (descend_referral) ---

  def test_referral_is_cached_via_cache_put
    st = primed_at_com("www.example.com.")
    # com. delegates example.com. to ns.example.com. with glue.
    referral = mkmsg(st,
      authority: [W::RR::NS.new(name: "example.com.", ttl: 3600, nsdname: "ns.example.com.")],
      additional: [W::RR::A.new(name: "ns.example.com.", ttl: 3600, addr: IPAddr.new("192.0.2.9").freeze)])
    st = I.apply_response(st, W.encode(referral), st.inflight_addr)

    # next_action drains the queued NS RRset + glue puts before anything else.
    a1 = I.next_action(st)
    assert_equal :cache_put, a1[0]
    keys = []
    until st.pending_cache_puts.empty?
      a = I.next_action(st)
      break unless a[0] == :cache_put
      keys << [a[1].name_lc, a[1].qtype]
      st = I.apply_cache_put_done(st)
    end
    assert_includes keys, ["example.com.", W::TYPE[:NS]]
    assert_includes keys, ["ns.example.com.", W::TYPE[:A]]
  end

  # --- root fallback on stale cache-started failure ---

  def test_cache_started_servfail_reprimes_from_root
    # A cache-started resolution whose only NS is exhausted: apply_random_bytes
    # finds no candidate → settle(:fail, :servfail) → re-prime from root once.
    st = base("x.example.com.", qmin: false).with(
      current_ns_candidates: [].freeze,
      started_from_delegation_cache: true,
      now: 1.0,
      phase: :need_random
    )
    st = I.apply_random_bytes(st, "\x00".b * 18)
    refute_equal :failed, st.phase, "must re-prime, not fail"
    assert_equal root_hints, st.current_ns_candidates
    refute st.started_from_delegation_cache
    assert_equal :need_clock, st.phase
  end

  def test_non_cache_started_servfail_fails
    st = base("x.example.com.", qmin: false).with(
      current_ns_candidates: [].freeze,
      started_from_delegation_cache: false,
      now: 1.0,
      phase: :need_random
    )
    st = I.apply_random_bytes(st, "\x00".b * 18)
    assert_equal :failed, st.phase
    assert_equal :servfail, st.final
  end

  private

  def primed_at_com(qname)
    com = I::NSCandidate.new(name: "ns.com.", addr: IPAddr.new("192.0.2.1").freeze, ttl: 3600, zone_cut: "com.")
    st = base(qname, qmin: false)
    st = I.apply_cache_hit(st, nil)
    st = st.with(current_ns_candidates: [com].freeze)
    st = I.apply_clock(st, 1.0)
    I.apply_random_bytes(st, "\x00".b * 18)
  end

  def mkmsg(state, answers: [], authority: [], additional: [], aa: 0, rcode: 0)
    _, oqt = I.outgoing_question(state)
    rq = W::Question.new(qname: state.expected_case, qtype: oqt, qclass: state.qclass)
    W::Message.new(
      header: W::Header.new(id: state.last_sent_tx, qr: 1, opcode: 0, aa: aa, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: rcode, qd_count: 1, an_count: answers.length, ns_count: authority.length, ar_count: additional.length),
      questions: [rq].freeze, answers: answers.freeze, authority: authority.freeze, additional: additional.freeze, edns: nil
    )
  end
end
