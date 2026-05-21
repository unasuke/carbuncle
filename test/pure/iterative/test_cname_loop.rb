# frozen_string_literal: true

require "test_helper"

class TestIterativeCnameLoop < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  def root_hints
    [I::NSCandidate.new(name: "a.root-servers.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")]
  end

  def primed_state(limits: S::LIMITS_V0)
    query = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A])
    state = I.initial(query: query, limits: limits, root_hints: root_hints)
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    I.apply_random_bytes(state, "\x00" * 18)
  end

  def cname_response(state, target)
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

  def test_self_loop_detected
    state = primed_state
    msg = cname_response(state, "example.com.")  # CNAME pointing to itself's previous qname
    state = I.apply_response(state, W.encode(msg), state.inflight_addr)
    assert_equal :failed, state.phase
    assert_equal :servfail, state.final
  end

  def test_chain_exceeds_max_servfails
    limits = S::Limits.new(**S::LIMITS_V0.to_h.merge(max_cname_chain: 3))
    state = primed_state(limits: limits)
    %w[a.example.com. b.example.com. c.example.com. d.example.com.].each do |target|
      msg = cname_response(state, target)
      state = I.apply_response(state, W.encode(msg), state.inflight_addr)
      break if state.phase == :failed
      state = I.apply_clock(state, 1.0)
      state = I.apply_random_bytes(state, "\x00" * 18)
    end
    assert_equal :failed, state.phase
    assert_equal :servfail, state.final
  end
end
