# frozen_string_literal: true

require "test_helper"

class TestIterativeBailiwick < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared

  def test_bailiwick_root_is_bailiwick_of_all
    assert I::Delegation.bailiwick?(zone: ".", name: "example.com.")
  end

  def test_bailiwick_exact_match
    assert I::Delegation.bailiwick?(zone: "example.com.", name: "example.com.")
  end

  def test_bailiwick_subdomain
    assert I::Delegation.bailiwick?(zone: "example.com.", name: "sub.example.com.")
  end

  def test_out_of_bailiwick_rejected
    refute I::Delegation.bailiwick?(zone: "example.com.", name: "evil.com.")
    refute I::Delegation.bailiwick?(zone: "example.com.", name: "fakeexample.com.")
  end

  def test_glue_outside_bailiwick_dropped
    ns = W::RR::NS.new(name: "example.com.", ttl: 60, nsdname: "ns.outside.tld.")
    bailiwick_glue = W::RR::A.new(name: "ns.outside.tld.", ttl: 60, addr: IPAddr.new("1.1.1.1").freeze)
    # zone_cut = example.com.; ns.outside.tld. is OOB
    candidates = I::Delegation.candidates_from_referral(
      zone_cut: "example.com.",
      authority_ns: [ns],
      additional: [bailiwick_glue]
    )
    assert_equal 1, candidates.length
    assert_nil candidates.first.addr, "OOB glue must not become a resolvable addr"
  end

  def test_in_bailiwick_glue_accepted
    ns = W::RR::NS.new(name: "example.com.", ttl: 60, nsdname: "ns.example.com.")
    glue = W::RR::A.new(name: "ns.example.com.", ttl: 60, addr: IPAddr.new("9.9.9.9").freeze)
    candidates = I::Delegation.candidates_from_referral(
      zone_cut: "example.com.",
      authority_ns: [ns],
      additional: [glue]
    )
    assert_equal 1, candidates.length
    assert_equal "9.9.9.9", candidates.first.addr.to_s
  end
end
