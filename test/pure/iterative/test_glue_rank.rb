# frozen_string_literal: true

require "test_helper"

# Phase 6 spec B-6 (R-16) / ADR-070: NS addresses learned from a referral's
# additional section (or a sidequery) are cached as glue, and only an NS-address
# sidequery may read them.
class TestIterativeGlueRank < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  C = Carbuncle::Resolver::Pure::Cache
  CW = Carbuncle::Resolver::Shared::CacheWrite
  S = Carbuncle::Resolver::Shared

  def test_ns_addresses_are_stored_as_glue_and_ns_rrsets_are_not
    a_key = C::Key.new(name_lc: "ns.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    a = CW.ns_entry(key: a_key, rrs: [W::RR::A.new(name: "ns.example.", ttl: 60, addr: IPAddr.new("192.0.2.1"))],
      limits: S::LIMITS_V0, now: 0.0)
    assert a.glue?
    ns_key = C::Key.new(name_lc: "example.", qtype: W::TYPE[:NS], qclass: W::CLASS_IN)
    ns = CW.ns_entry(key: ns_key, rrs: [W::RR::NS.new(name: "example.", ttl: 60, nsdname: "ns.example.")],
      limits: S::LIMITS_V0, now: 0.0)
    refute ns.glue?
  end

  def test_the_client_question_may_not_use_glue
    q = WireBuilder.query(qname: "ns.example.", qtype: W::TYPE[:A])
    st = I.initial(query: q, limits: S::LIMITS_V0, root_hints: [], qname_minimization: false)
    action = I.next_action(st)
    assert_equal :cache_lookup, action[0]
    assert_equal false, action[3]
  end
end
