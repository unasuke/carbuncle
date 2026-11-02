# frozen_string_literal: true

require "test_helper"

# Phase 6 spec D-2 (R-17 a): a negative without an SOA has no TTL to go by
# (RFC 2308 §5) and was cached for negative_max_ttl anyway. It is not cached
# now; the state machine returns an unconfirmed negative this way.
class TestCacheWriteNegative < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  CW = Carbuncle::Resolver::Shared::CacheWrite
  LIMITS = Carbuncle::Resolver::Shared::LIMITS_V0

  def response(rcode: 0, answers: [], authority: [], qtype: W::TYPE[:A])
    q = W::Question.new(qname: "x.example.", qtype: qtype, qclass: W::CLASS_IN)
    W::Message.new(
      header: W::Header.new(id: 1, qr: 1, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: rcode,
        qd_count: 1, an_count: answers.length, ns_count: authority.length, ar_count: 0),
      questions: [q].freeze, answers: answers.freeze, authority: authority.freeze,
      additional: [].freeze, edns: nil
    )
  end

  def entry(resp)
    CW.answer_entry(question: resp.questions.first, response: resp, limits: LIMITS, now: 0.0)
  end

  def soa
    W::RR::SOA.new(name: "example.", ttl: 300, mname: "ns.example.", rname: "admin.example.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 120)
  end

  def cname = W::RR::CNAME.new(name: "x.example.", ttl: 600, target: "y.example.")

  def test_nxdomain_without_an_soa_is_not_cached
    assert_nil entry(response(rcode: W::RCODE[:nxdomain]))
  end

  def test_nodata_without_an_soa_is_not_cached
    assert_nil entry(response)
  end

  def test_a_cname_chain_ending_in_nodata_without_an_soa_is_not_cached
    assert_nil entry(response(answers: [cname]))
  end

  def test_negatives_with_an_soa_are_cached_with_its_ttl
    nx = entry(response(rcode: W::RCODE[:nxdomain], authority: [soa]))
    assert_equal :nxdomain, nx.negative
    assert_equal 120, nx.ttl
    assert_equal :nodata, entry(response(authority: [soa])).negative
  end

  def test_a_cname_chain_ending_in_nodata_with_an_soa_is_still_cached
    refute_nil entry(response(answers: [cname], authority: [soa]))
  end

  def test_a_cname_query_s_answer_is_cached_without_an_soa
    refute_nil entry(response(answers: [cname], qtype: W::TYPE[:CNAME]))
  end
end
