# frozen_string_literal: true

require "test_helper"

# Phase 6 spec D-4 (R-23). RFC 2181 §8: a TTL with the most significant bit set
# counts as zero. The codec read it as an unsigned 32-bit value, so such a
# record was kept for up to positive_max_ttl, and on a cache miss the client
# saw the raw value (over 68 years). A miss answer now carries the same TTL
# ceiling as a cache hit.
class TestTtlBounds < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  NS1 = I::NSCandidate.new(name: "a.root.test.", addr: IPAddr.new("192.0.2.1").freeze, ttl: 3600, zone_cut: ".")

  # Encode an A response, then patch the answer's TTL field directly so
  # values the encoder would not produce can be fed to the decoder.
  def response_with_raw_ttl(raw_ttl)
    q = WireBuilder.query(qname: "x.example.", qtype: W::TYPE[:A])
    a = W::RR::A.new(name: "x.example.", ttl: 0x01020304, addr: IPAddr.new("192.0.2.7").freeze)
    bytes = W.encode(WireBuilder.response(query: q, answers: [a])).b
    at = bytes.index([0x01020304].pack("N"))
    bytes[at, 4] = [raw_ttl].pack("N")
    bytes
  end

  def test_a_ttl_with_the_top_bit_set_decodes_as_zero
    assert_equal 0, W.decode(response_with_raw_ttl(0x80000000)).answers.first.ttl
    assert_equal 0, W.decode(response_with_raw_ttl(0xFFFFFFFF)).answers.first.ttl
  end

  def test_the_largest_valid_ttl_is_kept
    assert_equal 0x7FFFFFFF, W.decode(response_with_raw_ttl(0x7FFFFFFF)).answers.first.ttl
  end

  def test_a_cache_miss_answer_is_capped_at_positive_max_ttl
    q = WireBuilder.query(qname: "x.example.", qtype: W::TYPE[:A])
    st = I.initial(query: q, limits: S::LIMITS_V0, root_hints: [NS1], qname_minimization: false)
    st = I.apply_cache_hit(st, nil)
    st = st.with(current_ns_candidates: [NS1].freeze)
    st = I.apply_clock(st, 1.0)
    st = I.apply_random_bytes(st, "\x00".b * 18)
    rq = W::Question.new(qname: st.expected_case, qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    a = W::RR::A.new(name: "x.example.", ttl: 7 * 86_400, addr: IPAddr.new("192.0.2.7").freeze)
    msg = W::Message.new(
      header: W::Header.new(id: st.last_sent_tx, qr: 1, opcode: 0, aa: 1, tc: 0, rd: 0, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 1, ns_count: 0, ar_count: 0),
      questions: [rq].freeze, answers: [a].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    st = I.apply_response(st, W.encode(msg), st.inflight_addr)
    assert_equal :done, st.phase
    assert_equal S::LIMITS_V0.positive_max_ttl, st.final.answers.first.ttl
  end

  def test_a_forwarded_answer_is_capped_too
    q = WireBuilder.query(qname: "x.example.", qtype: W::TYPE[:A])
    a = W::RR::A.new(name: "x.example.", ttl: 7 * 86_400, addr: IPAddr.new("192.0.2.7").freeze)
    upstream = WireBuilder.response(query: q, answers: [a])
    relayed = Carbuncle::Resolver::Pure::Forwarding.relay_response(upstream, q, max_ttl: 86_400)
    assert_equal 86_400, relayed.answers.first.ttl
  end
end
