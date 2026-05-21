# frozen_string_literal: true

require "test_helper"

class TestIterativeLimits < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  def shrink_limits(**overrides)
    h = S::LIMITS_V0.to_h.merge(overrides)
    S::Limits.new(**h)
  end

  def root_hints
    [I::NSCandidate.new(name: "a.root-servers.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")]
  end

  def primed_state(limits)
    query = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A])
    state = I.initial(query: query, limits: limits, root_hints: root_hints)
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    I.apply_random_bytes(state, "\x00" * 18)
  end

  def test_cname_chain_length_limit_servfails
    limits = shrink_limits(max_cname_chain: 2)
    state = primed_state(limits)
    targets = ["a.example.com.", "b.example.com.", "c.example.com.", "d.example.com."]
    targets.each_with_index do |target, i|
      break if state.phase == :failed
      # need_query → apply_response with a CNAME pointing to `target`
      msg = build_cname_response(state, target)
      state = I.apply_response(state, W.encode(msg), state.inflight_addr)
      break if state.phase == :failed
      # successful follow_cname leaves us in :need_clock — drive forward
      state = I.apply_clock(state, 100.0 + i)
      state = I.apply_random_bytes(state, "\x00" * 18)
    end
    assert_equal :failed, state.phase
    assert_equal :servfail, state.final
  end

  def test_sidequery_budget_exhaustion_servfails
    limits = shrink_limits(sidequery_budget: 1)
    state = primed_state(limits)
    # apply garbage bytes that fail to decode → retries consume the (1) budget
    state = I.apply_response(state, "garbage".b, state.inflight_addr)
    assert_equal :failed, state.phase
    assert_equal :servfail, state.final
  end

  def test_max_depth_limit_servfails
    limits = shrink_limits(max_depth: 1)
    state = primed_state(limits)
    # First referral OK
    msg = build_referral_response(state, "com.", ns_addr: "127.0.0.2")
    state = I.apply_response(state, W.encode(msg), state.inflight_addr)
    refute_equal :failed, state.phase
    # Bump to next round
    state = I.apply_clock(state, 2.0)
    state = I.apply_random_bytes(state, "\x00" * 18)
    msg = build_referral_response(state, "example.com.", ns_addr: "127.0.0.3")
    state = I.apply_response(state, W.encode(msg), state.inflight_addr)
    assert_equal :failed, state.phase
    assert_equal :servfail, state.final
  end

  private

  def build_cname_response(state, target)
    q = state.client_query.questions.first
    response_q = W::Question.new(qname: state.expected_case, qtype: q.qtype, qclass: q.qclass)
    cname = W::RR::CNAME.new(name: state.qname, ttl: 60, target: target)
    W::Message.new(
      header: W::Header.new(
        id: state.last_sent_tx, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 1, ns_count: 0, ar_count: 0
      ),
      questions: [response_q].freeze, answers: [cname].freeze,
      authority: [].freeze, additional: [].freeze, edns: nil
    )
  end

  def build_referral_response(state, zone, ns_addr:)
    q = state.client_query.questions.first
    response_q = W::Question.new(qname: state.expected_case, qtype: q.qtype, qclass: q.qclass)
    ns = W::RR::NS.new(name: zone, ttl: 60, nsdname: "ns.#{zone}")
    glue = W::RR::A.new(name: "ns.#{zone}", ttl: 60, addr: IPAddr.new(ns_addr).freeze)
    W::Message.new(
      header: W::Header.new(
        id: state.last_sent_tx, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 1, ar_count: 1
      ),
      questions: [response_q].freeze, answers: [].freeze,
      authority: [ns].freeze, additional: [glue].freeze, edns: nil
    )
  end
end
