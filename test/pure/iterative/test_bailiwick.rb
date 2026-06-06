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

  # Real-world root referral: the root delegates `com.` to `*.gtld-servers.net.`
  # whose glue is out-of-bailiwick of the CHILD zone (`com.`) but in-bailiwick of
  # the responding server's zone (the root `.`). With glue_zone set to the parent
  # the glue must be trusted, otherwise no TLD ever resolves.
  def test_glue_in_bailiwick_of_parent_zone_accepted
    ns = W::RR::NS.new(name: "com.", ttl: 172800, nsdname: "l.gtld-servers.net.")
    glue = W::RR::A.new(name: "l.gtld-servers.net.", ttl: 172800, addr: IPAddr.new("192.41.162.30").freeze)
    candidates = I::Delegation.candidates_from_referral(
      zone_cut: "com.",          # delegated child zone (stored on candidate)
      glue_zone: ".",            # responding server (root) authority zone
      authority_ns: [ns],
      additional: [glue]
    )
    assert_equal 1, candidates.length
    assert_equal "192.41.162.30", candidates.first.addr.to_s
    assert_equal "com.", candidates.first.zone_cut
  end

  # Same referral WITHOUT glue_zone (defaults to zone_cut="com.") reproduces the
  # old too-strict behavior: gtld-servers.net glue is dropped. This is the bug
  # that made every real query SERVFAIL; the state machine now passes glue_zone.
  def test_glue_zone_defaults_to_child_and_drops_parent_glue
    ns = W::RR::NS.new(name: "com.", ttl: 172800, nsdname: "l.gtld-servers.net.")
    glue = W::RR::A.new(name: "l.gtld-servers.net.", ttl: 172800, addr: IPAddr.new("192.41.162.30").freeze)
    candidates = I::Delegation.candidates_from_referral(
      zone_cut: "com.",
      authority_ns: [ns],
      additional: [glue]
    )
    assert_equal 1, candidates.length
    assert_nil candidates.first.addr
  end
end
