# frozen_string_literal: true

require "test_helper"

class TestIterative0x20 < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  def root_hints
    [I::NSCandidate.new(name: "a.root-servers.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")]
  end

  def primed_state
    query = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A])
    state = I.initial(query: query, limits: S::LIMITS_V0, root_hints: root_hints)
    state = I.apply_cache_hit(state, nil)
    state = I.apply_clock(state, 1.0)
    # Force 0x20 randomization to produce mixed case (entropy bytes all 0xFF → uppercase every alpha)
    I.apply_random_bytes(state, "\x00\x00\x00\x00".b + ("\xFF".b * 14))
  end

  def test_case_mismatch_response_discarded
    state = primed_state
    refute_equal "example.com.", state.expected_case # randomization actually changed case

    # Build response whose Question echoes the WRONG case (all-lowercase)
    response = build_response(state, qname_echo: "example.com.")
    new_state = I.apply_response(state, W.encode(response), state.inflight_addr)

    # Should NOT have succeeded; should be retrying or failed.
    refute_equal :done, new_state.phase
  end

  def test_case_match_response_accepted
    state = primed_state
    answer = W::RR::A.new(name: state.qname, ttl: 60, addr: IPAddr.new("1.2.3.4").freeze)
    response = build_response(state, qname_echo: state.expected_case, answers: [answer])
    new_state = I.apply_response(state, W.encode(response), state.inflight_addr)
    assert_equal :done, new_state.phase
  end

  def build_response(state, qname_echo:, answers: [])
    q = state.client_query.questions.first
    response_q = W::Question.new(qname: qname_echo, qtype: q.qtype, qclass: q.qclass)
    W::Message.new(
      header: W::Header.new(
        id: state.last_sent_tx, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 0, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: answers.length, ns_count: 0, ar_count: 0
      ),
      questions: [response_q].freeze, answers: answers.freeze,
      authority: [].freeze, additional: [].freeze, edns: nil
    )
  end
end
