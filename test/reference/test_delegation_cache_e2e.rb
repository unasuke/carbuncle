# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "smart_driver"

# End-to-end: a warm delegation cache lets a second resolution start below the
# root instead of re-walking it, so it issues strictly fewer upstream queries.
# (The win that fixes global.console.aws.amazon.com's 70-query / 7.6s resolve.)
class TestDelegationCacheE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  C = Carbuncle::Resolver::Pure::Cache

  def setup
    @stub = SmartDriverHarness.build_stub
    @stub.start
    @driver = SmartDriverHarness.build_driver(stub: @stub, cache: C::LRU.new(capacity: 1000))
  end

  def teardown
    @stub.stop
  end

  def query(name)
    WireBuilder.query(qname: name, qtype: W::TYPE[:A])
  end

  def test_warm_cache_reduces_upstream_queries
    # Cold: walks root → com. → example.com.
    r1 = @driver.resolve(query("example.com."), qname_minimization: true)
    assert_equal W::RCODE[:noerror], r1.header.rcode
    cold = @driver.upstream_count
    assert_operator cold, :>, 1

    # Warm: a different name in the same delegation chain. The root, com. and
    # example.com. delegations are now cached, so it starts at example.com.'s
    # servers and issues fewer queries.
    before = @driver.upstream_count
    r2 = @driver.resolve(query("sub.example.com."), qname_minimization: true)
    warm = @driver.upstream_count - before

    assert_equal W::RCODE[:noerror], r2.header.rcode
    assert_equal SmartDriverHarness::SUB_IP, r2.answers.find { |rr| rr.is_a?(W::RR::A) }.addr.to_s
    assert_operator warm, :<, cold,
      "warm resolution (#{warm} queries) should issue fewer than cold (#{cold})"
  end
end
