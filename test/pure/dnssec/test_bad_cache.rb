# frozen_string_literal: true

require "test_helper"

# Phase 6 spec B-5: the RFC 4035 §4.7 BAD cache.
class TestDnssecBadCache < Minitest::Test
  BC = Carbuncle::Resolver::Pure::DNSSEC::BadCache
  K = Carbuncle::Resolver::Pure::Cache::Key

  def key(name) = K.new(name_lc: name, qtype: 1, qclass: 1)

  def test_remembers_for_ttl_sec
    bc = BC.new
    bc.insert(key("bad.example."), reason: :signature_expired, ede: [:e].freeze, now: 100.0)
    rec = bc.lookup(key("bad.example."), now: 100.0 + BC::TTL_SEC - 1)
    assert_equal :signature_expired, rec.reason
    assert_equal [:e], rec.ede
    assert_nil bc.lookup(key("bad.example."), now: 100.0 + BC::TTL_SEC)
  end

  def test_capacity_is_bounded
    bc = BC.new(capacity: 2)
    3.times { |i| bc.insert(key("n#{i}.example."), reason: :x, ede: [], now: 0.0) }
    assert_equal 2, bc.size
    assert_nil bc.lookup(key("n0.example."), now: 0.0)
  end

  def test_clear
    bc = BC.new
    bc.insert(key("a.example."), reason: :x, ede: [], now: 0.0)
    bc.clear
    assert_nil bc.lookup(key("a.example."), now: 0.0)
  end
end
