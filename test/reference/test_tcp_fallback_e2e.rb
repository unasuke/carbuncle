# frozen_string_literal: true

require "test_helper"
require "smart_driver"

# End-to-end upstream TCP fallback (RFC 7766, ADR-042). With `truncate_udp: true`
# the stub authoritative answers every UDP query with TC=1 and empty sections, so
# resolution can ONLY succeed if the resolver retries each step over TCP (where the
# stub returns the full response). Exercises referral + answer fallback together.
class TestTcpFallbackE2E < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  RC = Carbuncle::Resolver::Reference::ResolveCLI

  def test_resolution_succeeds_via_tcp_when_udp_truncated
    with_stub(truncate_udp: true) do |driver|
      query = RC.build_query("example.com.", W::TYPE[:A])
      response = driver.resolve(query, qname_minimization: true)

      assert_equal W::RCODE[:noerror], response.header.rcode,
        "every step's UDP answer is TC=1; success proves TCP fallback worked"
      a = response.answers.find { |rr| rr.is_a?(W::RR::A) }
      refute_nil a, "expected an A answer obtained over TCP"
      assert_equal SmartDriverHarness::EXAMPLE_IP, a.addr.to_s
    end
  end

  def test_regression_plain_udp_resolution_without_truncation
    with_stub(truncate_udp: false) do |driver|
      query = RC.build_query("example.com.", W::TYPE[:A])
      response = driver.resolve(query, qname_minimization: true)

      assert_equal W::RCODE[:noerror], response.header.rcode
      a = response.answers.find { |rr| rr.is_a?(W::RR::A) }
      assert_equal SmartDriverHarness::EXAMPLE_IP, a.addr.to_s
    end
  end

  private

  def with_stub(truncate_udp:)
    stub = SmartDriverHarness.build_stub(truncate_udp: truncate_udp)
    stub.start
    driver = SmartDriverHarness.build_driver(stub: stub)
    yield driver
  ensure
    stub&.stop
  end
end
