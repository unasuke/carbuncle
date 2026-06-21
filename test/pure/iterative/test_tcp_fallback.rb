# frozen_string_literal: true

require "test_helper"

# RFC 7766 — a truncated (TC=1) UDP response is re-asked over TCP. The pure state
# machine detects TC in apply_response and re-emits the identical query (same addr
# / packet / TXID) with transport :tcp, guarding against an infinite loop if TCP
# is also truncated. (ADR-042)
class TestIterativeTcpFallback < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  ROOT = I::NSCandidate.new(name: "a.root.test.", addr: IPAddr.new("127.0.0.1").freeze, ttl: 3600, zone_cut: ".")

  # Drive a fresh resolution to the :need_query phase (one NS candidate, UDP).
  def primed(qname = "x.example.")
    q = WireBuilder.query(qname: qname, qtype: W::TYPE[:A])
    st = I.initial(query: q, limits: S::LIMITS_V0, root_hints: [ROOT], qname_minimization: false)
    st = I.apply_cache_hit(st, nil)
    st = st.with(current_ns_candidates: [ROOT].freeze)
    st = I.apply_clock(st, 1.0)
    I.apply_random_bytes(st, "\x00".b * 18)
  end

  def mkmsg(state, answers: [], authority: [], additional: [], aa: 1, rcode: 0, tc: 0)
    _, oqt = I.outgoing_question(state)
    rq = W::Question.new(qname: state.expected_case, qtype: oqt, qclass: state.qclass)
    W::Message.new(
      header: W::Header.new(id: state.last_sent_tx, qr: 1, opcode: 0, aa: aa, tc: tc, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: rcode, qd_count: 1, an_count: answers.length,
        ns_count: authority.length, ar_count: additional.length),
      questions: [rq].freeze, answers: answers.freeze, authority: authority.freeze,
      additional: additional.freeze, edns: nil
    )
  end

  def answer_rr(state)
    W::RR::A.new(name: state.qname, ttl: 60, addr: IPAddr.new("192.0.2.55").freeze)
  end

  def test_truncated_udp_response_reissues_over_tcp_with_same_query
    st = primed
    udp = I.next_action(st)
    assert_equal :query_ns, udp[0]
    assert_equal :udp, udp[3], "first attempt is UDP"
    addr = udp[1]
    packet = udp[2]

    st = I.apply_response(st, W.encode(mkmsg(st, tc: 1)), st.inflight_addr)

    tcp = I.next_action(st)
    assert_equal :query_ns, tcp[0]
    assert_equal :tcp, tcp[3], "TC=1 must switch the same query to TCP"
    assert_equal addr, tcp[1], "same NS address"
    assert_equal packet, tcp[2], "same packet bytes (same TXID/case) re-sent over TCP"
  end

  def test_tcp_response_is_processed_normally
    st = primed
    I.next_action(st) # :query_ns udp
    st = I.apply_response(st, W.encode(mkmsg(st, tc: 1)), st.inflight_addr) # -> :tcp
    I.next_action(st) # :query_ns tcp (same packet)

    # The full TCP answer (tc:0) finalizes the resolution.
    full = mkmsg(st, answers: [answer_rr(st)], tc: 0)
    st = I.apply_response(st, W.encode(full), st.inflight_addr)

    action = I.next_action(st)
    assert_equal :done, action[0], "complete TCP answer finalizes (no further TCP retry)"
    assert(action[1].answers.any? { |rr| rr.is_a?(W::RR::A) })
  end

  def test_tcp_also_truncated_does_not_loop
    st = primed
    I.next_action(st)
    st = I.apply_response(st, W.encode(mkmsg(st, tc: 1)), st.inflight_addr) # -> :tcp
    I.next_action(st)

    # Pathological: the TCP response is ALSO TC=1 (empty). We must NOT switch to
    # TCP again; with the single candidate exhausted this settles to SERVFAIL.
    st = I.apply_response(st, W.encode(mkmsg(st, tc: 1)), st.inflight_addr)

    action = I.next_action(st)
    refute_equal :query_ns, action[0], "must not re-issue a TCP query in a loop"
    assert_equal :fail, action[0]
  end

  def test_non_truncated_response_stays_udp
    st = primed
    udp = I.next_action(st)
    assert_equal :udp, udp[3]

    # A normal (tc:0) answer finalizes via the regular path; transport never
    # becomes :tcp.
    st = I.apply_response(st, W.encode(mkmsg(st, answers: [answer_rr(st)], tc: 0)), st.inflight_addr)
    assert_equal :done, I.next_action(st)[0]
  end
end
