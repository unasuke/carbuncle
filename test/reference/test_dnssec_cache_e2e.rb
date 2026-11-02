# frozen_string_literal: true

require "test_helper"
require "smart_driver"

# Cache round-trip for DNSSEC validation (ADR-043, cascade 5): a second query
# for the same name must hit the cache AND still come back with AD=1 and the
# RRSIG records that the DO=1 client expects. Pre-fix the cache stripped DNSSEC
# auxiliary records, so cache hits collapsed to :insecure even when the first
# miss validated as :secure.
class TestDnssecCacheE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  D = Carbuncle::Resolver::Pure::Wire::DnssecRR
  RC = Carbuncle::Resolver::Reference::ResolveCLI

  def setup
    @fixture = SmartDriverHarness.build_signed_stub
    @fixture.stub.start
    @driver = SmartDriverHarness.build_signed_driver(@fixture)
  end

  def teardown
    @fixture&.stub&.stop
  end

  def query(qname, qtype: W::TYPE[:A], do_flag: true)
    edns = do_flag ? W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: true, options: [].freeze) : nil
    W::Message.new(
      header: W::Header.new(id: 1, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0, qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0),
      questions: [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)].freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
    )
  end

  def test_cache_hit_still_returns_ad_and_rrsig
    # First query — cache miss, full upstream resolution + validation.
    r1 = @driver.resolve(query("signed.example."), qname_minimization: false)
    assert_equal W::RCODE[:noerror], r1.header.rcode
    assert_equal 1, r1.header.ad, "first (miss) query must validate to secure + AD"
    count_after_miss = @driver.upstream_count
    assert_operator count_after_miss, :>, 0, "first query went upstream"

    # Stop the stub so any upstream attempt on the second query would fail —
    # this also proves the second query truly came from cache, not the network.
    @fixture.stub.stop

    r2 = @driver.resolve(query("signed.example."), qname_minimization: false)
    assert_equal W::RCODE[:noerror], r2.header.rcode,
      "cache hit must succeed even with the stub down"
    assert_equal 1, r2.header.ad,
      "cache hit must re-validate to secure + AD (regression for ADR-043 cascade 5)"
    assert(r2.answers.any? { |rr| rr.is_a?(D::RRSIG) },
      "cache hit reconstructs RRSIG from entry.rrsig for DO=1 client")
    a = r2.answers.find { |rr| rr.is_a?(W::RR::A) }
    refute_nil a
    assert_equal @fixture.signed_ip, a.addr.to_s
    assert_equal count_after_miss, @driver.upstream_count, "no extra upstream query — pure cache hit"
  end

  # Phase 6 spec B-5 (R-11, R-13): the answer is cached after validation,
  # carrying its verdict, with the TTL capped by the RRSIG.
  def test_entry_is_stored_with_its_verdict_and_a_capped_ttl
    @driver.resolve(query("signed.example."), qname_minimization: false)
    key = Carbuncle::Resolver::Pure::Cache::Key.new(name_lc: "signed.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    entry = @driver.instance_variable_get(:@cache).get(key)
    refute_nil entry
    assert_equal :secure, entry.dnssec_state
    rrsig = entry.rrsig.find { |rr| rr.is_a?(D::RRSIG) }
    assert_operator entry.ttl, :<=, rrsig.original_ttl
  end

  def test_tampered_answer_is_not_cached
    # Rewrite the A record behind its (now stale) RRSIG, as an attacker would.
    # The stub's serving threads hold the zone, so edit its records in place.
    example = @fixture.stub.instance_variable_get(:@zones).find { |z| z.name == "example." }
    example.records.map! do |rr|
      (rr.is_a?(W::RR::A) && rr.name == "signed.example.") ? rr.with(addr: IPAddr.new("198.51.100.66").freeze) : rr
    end
    r = @driver.resolve(query("signed.example."), qname_minimization: false)
    assert_equal W::RCODE[:servfail], r.header.rcode
    key = Carbuncle::Resolver::Pure::Cache::Key.new(name_lc: "signed.example.", qtype: W::TYPE[:A], qclass: W::CLASS_IN)
    assert_nil @driver.instance_variable_get(:@cache).get(key), "bogus answers never enter the cache"
  end
end
