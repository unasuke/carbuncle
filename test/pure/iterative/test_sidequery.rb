# frozen_string_literal: true

require "test_helper"

# Sidequery: when a referral's NS is glueless and out-of-bailiwick (its address
# is not in the parent's glue), the resolver must resolve that NS name's address
# via a sub-resolution started from the root hints, inject the address back into
# the parent's candidate, and continue. (Regression: app.example.com,
# whose zone example.com is delegated to ns.cloudflare.com with no glue from
# .dev.) QMIN is left off here so the outgoing query is always the full qname.
class TestIterativeSidequery < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  ROOT_HINT = I::NSCandidate.new(name: "a.root.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")

  def root_hints
    [ROOT_HINT]
  end

  # Prime a resolution and place it "at" the given server set (so the next query
  # goes to them) in the :need_query phase.
  def primed(qname, candidates:, qmin: false)
    query = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    st = I.initial(query: query, limits: S::LIMITS_V0, root_hints: root_hints, qname_minimization: qmin)
    st = I.apply_cache_hit(st, nil)
    st = st.with(current_ns_candidates: candidates.freeze)
    st = I.apply_clock(st, 1.0)
    I.apply_random_bytes(st, "\x00".b * 18)
  end

  def reprime(st, now)
    st = I.apply_clock(st, now)
    I.apply_random_bytes(st, "\x00".b * 18)
  end

  def parent_server(zone)
    I::NSCandidate.new(name: "ns.#{zone}", addr: IPAddr.new("192.0.2.1").freeze, ttl: 3600, zone_cut: zone)
  end

  def mkmsg(state, answers: [], authority: [], additional: [], aa: 0, rcode: 0)
    _, oqt = I.outgoing_question(state)
    rq = W::Question.new(qname: state.expected_case, qtype: oqt, qclass: state.qclass)
    W::Message.new(
      header: W::Header.new(
        id: state.last_sent_tx, qr: 1, opcode: 0, aa: aa, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: rcode,
        qd_count: 1, an_count: answers.length, ns_count: authority.length, ar_count: additional.length
      ),
      questions: [rq].freeze, answers: answers.freeze,
      authority: authority.freeze, additional: additional.freeze, edns: nil
    )
  end

  def soa(zone)
    W::RR::SOA.new(name: zone, ttl: 3600, mname: "ns.#{zone}", rname: "admin.#{zone}",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300)
  end

  # com delegates child_zone to ns_name with NO glue.
  def glueless_referral(state, child_zone, ns_name)
    mkmsg(state, authority: [W::RR::NS.new(name: child_zone, ttl: 3600, nsdname: ns_name)])
  end

  def apply(state, msg)
    I.apply_response(state, W.encode(msg), state.inflight_addr)
  end

  def test_sidequery_starts_for_glueless_oob_ns
    state = primed("www.example.com.", candidates: [parent_server("com.")])
    state = apply(state, glueless_referral(state, "example.com.", "ns.example.net."))
    refute_equal :failed, state.phase
    c = state.current_ns_candidates.find { |x| x.name == "ns.example.net." }
    refute_nil c
    assert_nil c.addr, "out-of-bailiwick NS with no glue is address-less"

    state = reprime(state, 2.0)
    refute_nil state.sidequery, "an address-less NS must trigger a sidequery"
    assert_equal "ns.example.net.", state.sidequery[:ns_name]
    assert_equal :A, state.sidequery[:family]
    assert_equal "ns.example.net.", state.qname
    assert_equal root_hints, state.current_ns_candidates, "sidequery restarts from the root hints"
    refute_nil state.parent
    assert_equal "www.example.com.", state.parent.qname
    assert_equal 1, state.oob_targets_used
  end

  def test_sidequery_resolves_and_injects_address_into_parent
    state = primed("www.example.com.", candidates: [parent_server("com.")])
    state = apply(state, glueless_referral(state, "example.com.", "ns.example.net."))
    state = reprime(state, 2.0) # now a sidequery sub-resolution for ns.example.net.

    # sub resolves the NS name from root; feed it the A answer.
    state = reprime(state, 3.0)
    a = W::RR::A.new(name: "ns.example.net.", ttl: 3600, addr: IPAddr.new("203.0.113.9").freeze)
    state = apply(state, mkmsg(state, answers: [a], aa: 1))

    assert_nil state.sidequery, "back at the parent resolution"
    assert_equal "www.example.com.", state.qname
    c = state.current_ns_candidates.find { |x| x.name == "ns.example.net." }
    refute_nil c
    assert_equal "203.0.113.9", c.addr.to_s, "resolved address injected into the parent candidate"
    assert_equal :need_clock, state.phase
  end

  def test_aaaa_fallback_when_a_is_empty
    state = primed("www.example.com.", candidates: [parent_server("com.")])
    state = apply(state, glueless_referral(state, "example.com.", "ns.example.net."))
    state = reprime(state, 2.0) # A sidequery
    assert_equal :A, state.sidequery[:family]

    state = reprime(state, 3.0)
    # NODATA for the A query → fall back to AAAA.
    state = apply(state, mkmsg(state, authority: [soa("example.net.")], aa: 1))
    refute_nil state.sidequery
    assert_equal :AAAA, state.sidequery[:family]
    assert_equal "ns.example.net.", state.sidequery[:ns_name]
  end

  def test_in_domain_glueless_ns_is_skipped_not_sidequeried
    state = primed("www.example.com.", candidates: [parent_server("com.")])
    # In-domain NS (ns.example.com.) with no glue is a lame delegation; resolving
    # it would require example.com. itself → never resolve it, only look it up
    # in the cache (Phase 6 spec D-4 / R-20), and skip it on a miss.
    state = apply(state, glueless_referral(state, "example.com.", "ns.example.com."))
    state = reprime(state, 2.0)
    assert state.sidequery[:cache_only], "an in-domain glueless NS is only looked up"
    assert_equal :cache_lookup, I.next_action(state)[0]
    state = I.apply_cache_hit(state, nil) # A: miss
    assert_equal :AAAA, state.sidequery[:family]
    assert state.sidequery[:cache_only]
    state = I.apply_cache_hit(state, nil) # AAAA: miss
    assert_nil state.sidequery
    state = reprime(state, 3.0)
    assert_equal :failed, state.phase
    assert_equal :servfail, state.final
  end

  def test_in_domain_glueless_ns_uses_a_cached_address
    state = primed("www.example.com.", candidates: [parent_server("com.")])
    state = apply(state, glueless_referral(state, "example.com.", "ns.example.com."))
    budget = state.sidequery_budget
    state = reprime(state, 2.0)
    key, = I.next_action(state)[1]
    assert_equal "ns.example.com.", key.name_lc
    assert I.next_action(state)[3], "glue from another referral is fine for an NS address"
    a = W::RR::A.new(name: "ns.example.com.", ttl: 3600, addr: IPAddr.new("198.51.100.53").freeze)
    entry = Carbuncle::Resolver::Pure::Cache::Entry.new(
      owner: "ns.example.com.", type: W::TYPE[:A], rdata: [a].freeze, ttl: 3600, inserted_at: 0.0,
      dnssec_state: :indeterminate, rrsig: nil, negative: false, negative_soa: nil
    )
    state = I.apply_cache_hit(state, entry)
    assert_nil state.sidequery, "back at the parent"
    assert_equal budget, state.sidequery_budget, "a cache lookup costs no sidequery budget"
    state = reprime(state, 3.0)
    state = I.apply_cache_put_done(state) while I.next_action(state)[0] == :cache_put # the referral's NS
    assert_equal :query_ns, I.next_action(state)[0]
    assert_equal "198.51.100.53", state.inflight_addr.to_s, "the cached address is queried"
  end

  def test_sidequery_skipped_when_oob_target_limit_reached
    state = primed("www.example.com.", candidates: [parent_server("com.")])
    state = apply(state, glueless_referral(state, "example.com.", "ns.example.net."))
    state = state.with(oob_targets_used: S::LIMITS_V0.max_out_of_bailiwick_target)
    state = reprime(state, 2.0)
    assert_nil state.sidequery, "must not exceed max_out_of_bailiwick_target"
    assert_equal :failed, state.phase
    assert_equal :servfail, state.final
  end

  # Regression (www.at-elise.com): a delegation's NS names commonly resolve to
  # overlapping addresses (ns / ns2 sharing an IP). A REFUSED (or timeout) from
  # that shared IP must mark EVERY candidate holding it as tried and advance to
  # the next distinct server — not reselect the same IP forever until the total
  # resolve deadline SERVFAILs. Two names at X (one REFUSED) + one at Y must fail
  # over to Y and succeed.
  def resolved_ns(name, addr, zone)
    I::NSCandidate.new(name: name, addr: IPAddr.new(addr).freeze, ttl: 3600, zone_cut: zone)
  end

  def test_shared_address_refused_fails_over_to_distinct_server
    zone = "example.com."
    candidates = [
      resolved_ns("ns.example.net.", "192.0.2.10", zone),
      resolved_ns("ns2.example.net.", "192.0.2.10", zone), # same IP as ns.
      resolved_ns("ns6.example.jp.", "192.0.2.20", zone)   # the one that works
    ]
    state = primed("www.example.com.", candidates: candidates)
    assert_equal "192.0.2.10", state.inflight_addr.to_s, "first query goes to the shared IP"

    # REFUSED from the shared IP.
    state = apply(state, mkmsg(state, rcode: W::RCODE[:refused]))
    refute_equal :failed, state.phase, "one REFUSED must not fail the whole resolution"
    state = reprime(state, 2.0)
    assert_equal "192.0.2.20", state.inflight_addr.to_s,
      "must advance to the distinct server, not loop on the shared IP"

    # The working server answers.
    a = W::RR::A.new(name: "www.example.com.", ttl: 300, addr: IPAddr.new("198.51.100.7").freeze)
    state = apply(state, mkmsg(state, answers: [a], aa: 1))
    assert_equal :done, state.phase
    assert_equal "198.51.100.7", state.final.answers.first.addr.to_s
  end
end
