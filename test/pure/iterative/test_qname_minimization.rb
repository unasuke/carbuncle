# frozen_string_literal: true

require "test_helper"

class TestQnameMinimization < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  def root_hints
    [I::NSCandidate.new(
      name: "a.root-servers.test.",
      addr: IPAddr.new("127.0.0.1").freeze,
      ttl: 3600,
      zone_cut: "."
    )]
  end

  def initial_with_qmin(qname)
    query = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    I.initial(query: query, limits: S::LIMITS_V0, root_hints: root_hints, qname_minimization: true)
  end

  def initial_without_qmin(qname)
    query = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    I.initial(query: query, limits: S::LIMITS_V0, root_hints: root_hints, qname_minimization: false)
  end

  def test_default_initial_is_legacy_full_qname
    state = initial_without_qmin("a.b.c.example.com.")
    name, type = I.outgoing_question(state)
    assert_equal "a.b.c.example.com.", name
    assert_equal W::TYPE[:A], type
    refute I.intermediate_stage?(state)
  end

  def test_qmin_initial_starts_at_first_label
    state = initial_with_qmin("a.b.c.example.com.")
    name, type = I.outgoing_question(state)
    assert_equal "com.", name
    assert_equal W::TYPE[:NS], type
    assert I.intermediate_stage?(state)
  end

  def test_qmin_progresses_label_by_label
    state = initial_with_qmin("a.b.c.example.com.")
    assert_equal "com.", I.outgoing_question(state)[0]

    progressed = state.with(minimization_progress: 1)
    assert_equal "example.com.", I.outgoing_question(progressed)[0]
    assert_equal W::TYPE[:NS], I.outgoing_question(progressed)[1]

    progressed = state.with(minimization_progress: 2)
    assert_equal "c.example.com.", I.outgoing_question(progressed)[0]

    progressed = state.with(minimization_progress: 3)
    assert_equal "b.c.example.com.", I.outgoing_question(progressed)[0]
  end

  def test_qmin_final_stage_uses_original_qtype
    state = initial_with_qmin("a.b.c.example.com.")
    final = state.with(minimization_progress: 4) # full_labels.length - 1 == 4
    name, type = I.outgoing_question(final)
    assert_equal "a.b.c.example.com.", name
    assert_equal W::TYPE[:A], type
    refute I.intermediate_stage?(final)
  end

  def test_qmin_single_label_skips_minimization
    # A single-label qname has no intermediate stages
    state = initial_with_qmin("localhost.")
    refute I.intermediate_stage?(state), "single-label qname should not have intermediate QMin stages"
    name, type = I.outgoing_question(state)
    assert_equal "localhost.", name
    assert_equal W::TYPE[:A], type
  end

  def test_qmin_apply_random_bytes_uses_minimized_qname
    state = initial_with_qmin("sub.example.com.")
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    state = I.apply_random_bytes(state, "\x00".b * 18)

    # expected_case should be a case-randomized "com." (length 4 characters + "." => "com.")
    assert_equal "com.".bytesize, state.expected_case.bytesize
    assert_equal "com.", state.expected_case.downcase
    # The encoded packet must carry NS qtype, not A
    decoded = W.decode(state.pending[:packet])
    assert_equal "com.", decoded.questions.first.qname.downcase
    assert_equal W::TYPE[:NS], decoded.questions.first.qtype
  end

  def test_qmin_progress_advances_after_referral
    # Simulate the resolver receiving a referral for "com." at root.
    # After descend_referral, intermediate_stage? was true so progress should advance.
    state = initial_with_qmin("example.com.")
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    state = I.apply_random_bytes(state, "\x00".b * 18)

    referral = W::Message.new(
      header: W::Header.new(
        id: state.last_sent_tx, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 1, ar_count: 1
      ),
      questions: [W::Question.new(qname: state.expected_case, qtype: W::TYPE[:NS], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze,
      authority: [W::RR::NS.new(name: "com.", ttl: 3600, nsdname: "a.gtld.com.")].freeze,
      additional: [W::RR::A.new(name: "a.gtld.com.", ttl: 3600, addr: IPAddr.new("192.5.6.30").freeze)].freeze,
      edns: nil
    )
    after = I.apply_response(state, W.encode(referral), state.inflight_addr)
    refute_equal :failed, after.phase
    assert_equal 1, after.minimization_progress
    # Now next outgoing should be the final stage with original qtype A
    name, type = I.outgoing_question(after)
    assert_equal "example.com.", name
    assert_equal W::TYPE[:A], type
  end

  def test_qmin_descends_on_ns_in_answer_section
    # When the queried server is authoritative for the child zone too, an
    # intermediate "X NS" query is answered authoritatively with the NS RRset in
    # the ANSWER section (aa=1) instead of a referral in AUTHORITY. The resolver
    # must still descend, otherwise the NS RRset is ignored and it SERVFAILs
    # (regression: www.youtube.com, whose CNAME target sits under l.google.com,
    # a zone served by google.com's own nameservers).
    state = initial_with_qmin("example.com.")
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    state = I.apply_random_bytes(state, "\x00".b * 18)

    answer = W::Message.new(
      header: W::Header.new(
        id: state.last_sent_tx, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 1, ns_count: 0, ar_count: 1
      ),
      questions: [W::Question.new(qname: state.expected_case, qtype: W::TYPE[:NS], qclass: W::CLASS_IN)].freeze,
      answers: [W::RR::NS.new(name: "com.", ttl: 3600, nsdname: "a.gtld.com.")].freeze,
      authority: [].freeze,
      additional: [W::RR::A.new(name: "a.gtld.com.", ttl: 3600, addr: IPAddr.new("192.5.6.30").freeze)].freeze,
      edns: nil
    )
    after = I.apply_response(state, W.encode(answer), state.inflight_addr)

    refute_equal :failed, after.phase, "must descend on NS in the answer section, not SERVFAIL"
    assert_equal 1, after.minimization_progress
    cand = after.current_ns_candidates.find { |c| c.name == "a.gtld.com." }
    refute_nil cand, "should descend to the child zone's nameserver"
    assert_equal "192.5.6.30", cand.addr.to_s
  end

  def test_qmin_advances_past_empty_non_terminal
    # An interior label that exists but is not a zone cut answers "X NS" with
    # NODATA (NOERROR, an SOA, no NS) — e.g. ns.cloudflare.com inside
    # cloudflare.com, or sub.example.com. The resolver must advance one label and
    # re-ask the SAME servers, not finalize. (Regression: app.example.com.)
    state = initial_with_qmin("example.com.") # "com." (intermediate) -> "example.com." (final)
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    state = I.apply_random_bytes(state, "\x00".b * 18)
    before_candidates = state.current_ns_candidates

    nodata = W::Message.new(
      header: W::Header.new(
        id: state.last_sent_tx, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 1, ar_count: 0
      ),
      questions: [W::Question.new(qname: state.expected_case, qtype: W::TYPE[:NS], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze,
      authority: [W::RR::SOA.new(name: "com.", ttl: 300, mname: "ns.com.", rname: "admin.com.",
        serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300)].freeze,
      additional: [].freeze, edns: nil
    )
    after = I.apply_response(state, W.encode(nodata), state.inflight_addr)

    refute_equal :failed, after.phase, "NODATA at an interior label must not SERVFAIL"
    refute_equal :done, after.phase, "NODATA at an interior label must not finalize"
    assert_equal 1, after.minimization_progress
    assert_equal before_candidates, after.current_ns_candidates, "re-ask the same servers for the longer name"
    name, type = I.outgoing_question(after)
    assert_equal "example.com.", name
    assert_equal W::TYPE[:A], type
  end

  def test_qmin_falls_back_to_full_qname_on_interior_nxdomain
    # awsdns/Route53 answer NXDOMAIN (not NODATA) for an empty non-terminal, so
    # an interior minimized "X NS" query can wrongly return NXDOMAIN even though
    # the full name exists. The resolver must NOT finalize NXDOMAIN: it disables
    # minimization and re-asks the SAME servers with the full qname, where a
    # genuine NXDOMAIN would resurface authoritatively (RFC 9156 §2.4.1).
    # Regression: x.com via {a..d}.{r10,u10}.twtrdns.net (interior u10/r10 ENTs).
    state = initial_with_qmin("a.b.example.com.")
    # Park at an interior label ("example.com." NS) so the fallback's jump to the
    # final stage (progress 3) is distinguishable from a one-label advance.
    state = state.with(minimization_progress: 1)
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    state = I.apply_random_bytes(state, "\x00".b * 18)
    before_candidates = state.current_ns_candidates

    nxdomain = W::Message.new(
      header: W::Header.new(
        id: state.last_sent_tx, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: W::RCODE[:nxdomain],
        qd_count: 1, an_count: 0, ns_count: 1, ar_count: 0
      ),
      questions: [W::Question.new(qname: state.expected_case, qtype: W::TYPE[:NS], qclass: W::CLASS_IN)].freeze,
      answers: [].freeze,
      authority: [W::RR::SOA.new(name: "example.com.", ttl: 300, mname: "ns.example.com.", rname: "admin.example.com.",
        serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300)].freeze,
      additional: [].freeze, edns: nil
    )
    after = I.apply_response(state, W.encode(nxdomain), state.inflight_addr)

    refute_equal :failed, after.phase, "interior NXDOMAIN (ENT) must not SERVFAIL"
    refute_equal :done, after.phase, "interior NXDOMAIN (ENT) must not finalize NXDOMAIN"
    assert_equal 3, after.minimization_progress, "fallback jumps straight to the final (full-qname) stage"
    refute I.intermediate_stage?(after)
    assert_equal before_candidates, after.current_ns_candidates, "re-ask the same servers with the full qname"
    name, type = I.outgoing_question(after)
    assert_equal "a.b.example.com.", name
    assert_equal W::TYPE[:A], type
  end
end
